import { useState, type ReactNode } from "react";
import type { DatabaseConnectionInput, DatabaseEncryption, DatabaseStatus, DatabaseTestResult, PreviousDatabase, ServerCertificate } from "@sbom/shared";
import { CopyButton } from "../../components/ActionPlan.tsx";
import { databaseMoveStarted, serverRestarting } from "../../components/NoDatabase.tsx";
import { Badge, Button, Card, CardHeader, Checkbox, ErrorBanner, FormError, FormRow, LoadingBlock, Modal, PageHeader, Textarea, TextInput } from "../../components/ui.tsx";
import { useChangeDatabaseConnection, useDatabaseStatus, useDeletePreviousDatabase, useMoveDatabase, useServerCertificate, useTestDatabase } from "../../lib/database.ts";
import { formatBytes, formatDateTime, formatNumber } from "../../lib/format.ts";

const REQUEST = `An empty PostgreSQL database for the SBOM Platform, version 16 to 19.

- Database: sbom, encoding UTF8
- User: sbom, owner of that database, no administrator rights
- Extensions in it: pg_trgm and pgcrypto
- Encrypted connections (TLS), and the CA certificate that signed the server's certificate.
  Without a CA: the SHA-256 fingerprint of the server's certificate
- Sign-in with SCRAM (scram-sha-256)
- Access from the platform's server to port 5432
- At least 10 connections for this user
- Regular backups`;

/** Administration > Database: where the platform keeps its data, and moving it. */
export function AdminDatabasePage() {
  const { data, isLoading, error, refetch } = useDatabaseStatus();
  return (
    <div className="max-w-4xl space-y-4">
      <PageHeader title="Database" subtitle="Where the platform keeps its data. SBOM files and the scanners' databases always stay on this server." />
      {isLoading ? <LoadingBlock /> : error || !data ? <ErrorBanner error={error} onRetry={() => void refetch()} /> : <Content status={data} />}
    </div>
  );
}

function Content({ status }: { status: DatabaseStatus }) {
  const { external } = status;
  const [place, setPlace] = useState(status.where);
  return (
    <>
      <LastMove status={status} />
      <Card>
        <CardHeader
          title="Current Database"
          actions={
            <span className="flex gap-1.5">
              {external?.encryption === "none" ? <Badge tone="warn" title="Anybody who can listen on the network between the two servers can read the data.">Not encrypted</Badge> : null}
              <Badge tone="ok">Connected</Badge>
            </span>
          }
        />
        <dl className="grid grid-cols-2 gap-4 p-4 sm:grid-cols-4">
          <Fact name="Where">{external ? external.host : "On this server"}</Fact>
          <Fact name="Version">PostgreSQL {status.version}</Fact>
          <Fact name="Size">{formatBytes(status.sizeBytes)}</Fact>
          {external ? (
            <Fact name="Answers in">{status.answersInMs < 1 ? "Less than 1 ms" : `${Math.round(status.answersInMs)} ms`}</Fact>
          ) : (
            <Fact name="Last backup">{status.lastBackupAt ? formatDateTime(status.lastBackupAt) : "Not known"}</Fact>
          )}
        </dl>
      </Card>
      <Card>
        <CardHeader title="Where the Data Is Kept" />
        <div className="space-y-4 p-4">
          <div role="radiogroup" aria-label="Where the data is kept" className="grid gap-3 sm:grid-cols-2">
            <Place chosen={place === "here"} onChoose={() => setPlace("here")} title="On this server" text="Installed with the platform. Backed up every night. Nothing to set up." />
            <Place chosen={place === "external"} onChoose={() => setPlace("external")} title="On another server" text="A PostgreSQL database of your organization, looked after by your database team." />
          </div>
          {status.cannotMove ? (
            place === status.where ? null : <p className="rounded-md bg-warn-subtle px-3 py-2 text-sm text-warn">{status.cannotMove}</p>
          ) : place === "external" ? (
            external ? <InUse external={external} /> : <NewConnection />
          ) : external ? (
            <MoveBack host={external.host} />
          ) : null}
        </div>
      </Card>
      {status.previous.length > 0 ? <Previous list={status.previous} /> : null}
    </>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-text-muted">{name}</dt>
      <dd className="text-sm font-medium break-words">{children}</dd>
    </div>
  );
}

function Place({ chosen, onChoose, title, text }: { chosen: boolean; onChoose: () => void; title: string; text: string }) {
  return (
    <label className={`flex cursor-pointer gap-2.5 rounded-lg border p-3 ${chosen ? "border-accent bg-accent-subtle" : "border-border-strong hover:bg-bg-subtle"}`}>
      <input type="radio" name="database-place" checked={chosen} onChange={onChoose} className="mt-1 self-start accent-accent" />
      <span>
        <span className="block text-sm font-semibold">{title}</span>
        <span className="block text-xs text-text-muted">{text}</span>
      </span>
    </label>
  );
}

function LastMove({ status: { lastMove, external } }: { status: DatabaseStatus }) {
  if (!lastMove) return null;
  // Old news after a day.
  if (Date.now() - new Date(lastMove.finishedAt).getTime() > 86_400_000) return null;
  const when = formatDateTime(lastMove.finishedAt);
  if (!lastMove.ok) {
    return (
      <div role="status" className="rounded-lg border border-danger bg-danger-subtle px-4 py-3 text-sm">
        <p className="font-medium text-danger">The data was not moved ({when})</p>
        <p className="mt-0.5">{lastMove.message} The platform goes on with the database it had.</p>
      </div>
    );
  }
  return (
    <div role="status" className="rounded-lg border border-ok bg-ok-subtle px-4 py-3 text-sm">
      <p className="font-medium text-ok">The data was moved to {external ? external.host : "this server"} ({when})</p>
      {lastMove.rows > 0 ? (
        <p className="mt-0.5">
          {formatNumber(lastMove.rows)} rows in {lastMove.tables} tables, all compared, in {lastMove.seconds < 90 ? `${lastMove.seconds} seconds` : `${Math.round(lastMove.seconds / 60)} minutes`}.
        </p>
      ) : null}
    </div>
  );
}

function Checks({ result }: { result: DatabaseTestResult }) {
  return (
    <ul className="divide-y divide-border-base rounded-md border border-border-base text-[13px]">
      {result.checks.map((c) => (
        <li key={c.name} className="grid grid-cols-[1.25rem_1fr] gap-x-2 px-3 py-1.5 sm:grid-cols-[1.25rem_9rem_1fr]">
          <span className={`font-bold ${!c.ok ? "text-danger" : c.warn ? "text-warn" : "text-ok"}`} role="img" aria-label={!c.ok ? "Failed" : c.warn ? "Note" : "Passed"}>{!c.ok ? "✕" : c.warn ? "!" : "✓"}</span>
          <span className="font-medium">{c.name}</span>
          <span className="col-start-2 min-w-0 break-words text-text-muted sm:col-start-3">{c.text}</span>
        </li>
      ))}
    </ul>
  );
}

interface Fields { host: string; port: string; database: string; user: string; password: string; caCertificate: string }

/** How the connection is protected, and what a person confirmed for it. */
interface Protection {
  encryption: DatabaseEncryption;
  certificate: ServerCertificate | null;
  certificateConfirmed: boolean;
  acceptUnencrypted: boolean;
}

interface ConnectionForm {
  f: Fields;
  protection: Protection;
  /** The server and port typed, when they are complete. */
  server: { host: string; port: number } | null;
  /** The connection the fields make, or null while something is missing. */
  connection: DatabaseConnectionInput | null;
  set: (key: keyof Fields) => (value: string) => void;
  setProtection: (change: Partial<Protection>) => void;
}

function useConnectionForm(initial: Omit<Fields, "password"> & Pick<Protection, "encryption" | "certificate">, passwordStored: boolean): ConnectionForm {
  const { encryption, certificate, ...fields } = initial;
  const [f, setF] = useState<Fields>({ ...fields, password: "" });
  const [protection, setP] = useState<Protection>({ encryption, certificate, certificateConfirmed: certificate !== null, acceptUnencrypted: encryption === "none" });
  const port = Number(f.port);
  const server = f.host.trim() !== "" && Number.isInteger(port) && port > 0 && port < 65536 ? { host: f.host.trim(), port } : null;
  const complete = f.database.trim() !== "" && f.user.trim() !== "" && (f.password !== "" || passwordStored);
  const p = protection;
  const chosen =
    p.encryption === "ca" ? { encryption: p.encryption, caCertificate: f.caCertificate.trim() }
    : p.encryption === "none" ? (p.acceptUnencrypted ? { encryption: p.encryption, acceptUnencrypted: true } : null)
    : p.certificate && p.certificateConfirmed ? { encryption: p.encryption, pinnedCertificate: p.certificate.pem }
    : null;
  return {
    f,
    protection,
    server,
    connection: server && complete && chosen
      ? { ...server, database: f.database.trim(), user: f.user.trim(), ...chosen, ...(f.password === "" ? {} : { password: f.password }) }
      : null,
    set: (key) => (value) => {
      setF((old) => ({ ...old, [key]: value }));
      // A certificate was confirmed for one server.
      if (key === "host" || key === "port") setP((old) => ({ ...old, certificate: null, certificateConfirmed: false }));
    },
    setProtection: (change) => setP((old) => ({ ...old, ...change })),
  };
}

function ConnectionFields({ form, passwordStored }: { form: ConnectionForm; passwordStored: boolean }) {
  const { f, set, protection } = form;
  return (
    <div className="grid gap-3 sm:grid-cols-6">
      <div className="sm:col-span-4">
        <FormRow label="Server" htmlFor="db-host" hint={protection.encryption === "ca" ? "The name that is on the server's certificate." : undefined}>
          <TextInput id="db-host" value={f.host} onChange={set("host")} placeholder="db.example.com" autoComplete="off" />
        </FormRow>
      </div>
      <div className="sm:col-span-2">
        <FormRow label="Port" htmlFor="db-port"><TextInput id="db-port" value={f.port} onChange={set("port")} /></FormRow>
      </div>
      <div className="sm:col-span-2">
        <FormRow label="Database" htmlFor="db-name"><TextInput id="db-name" value={f.database} onChange={set("database")} autoComplete="off" /></FormRow>
      </div>
      <div className="sm:col-span-2">
        <FormRow label="User" htmlFor="db-user"><TextInput id="db-user" value={f.user} onChange={set("user")} autoComplete="off" /></FormRow>
      </div>
      <div className="sm:col-span-2">
        <FormRow label="Password" htmlFor="db-password" hint={passwordStored ? "Leave empty to keep the stored one." : undefined}>
          <TextInput id="db-password" type="password" value={f.password} onChange={set("password")} autoComplete="new-password" />
        </FormRow>
      </div>
      <div className="sm:col-span-6">
        <EncryptionFields form={form} />
      </div>
    </div>
  );
}

const ENCRYPTIONS: { value: DatabaseEncryption; title: string; text: string }[] = [
  { value: "ca", title: "Encrypted, certificate checked", text: "Recommended. The certificate must come from a known CA and carry the server's name." },
  { value: "pinned", title: "Encrypted, trust this server's certificate", text: "When there is no CA certificate, or another name is on it. You confirm the certificate once." },
  { value: "none", title: "Not encrypted", text: "Only when the server offers no encryption." },
];

function EncryptionFields({ form: { f, set, protection, setProtection, server } }: { form: ConnectionForm }) {
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-text-muted">Encryption</legend>
      <div className="divide-y divide-border-base rounded-md border border-border-strong">
        {ENCRYPTIONS.map((e) => {
          const chosen = protection.encryption === e.value;
          return (
            <div key={e.value} className={chosen ? "bg-bg-subtle" : ""}>
              <label className="flex cursor-pointer gap-2.5 px-3 py-2">
                <input type="radio" name="database-encryption" checked={chosen} onChange={() => setProtection({ encryption: e.value })} className="mt-0.5 self-start accent-accent" />
                <span>
                  <span className="block text-[13px] font-medium">{e.title}</span>
                  <span className="block text-xs text-text-muted">{e.text}</span>
                </span>
              </label>
              {chosen ? (
                <div className="px-3 pb-3 sm:pl-9">
                  {e.value === "ca" ? (
                    <FormRow label="CA certificate (only when your organization has its own CA)" htmlFor="db-ca">
                      <Textarea id="db-ca" rows={3} value={f.caCertificate} onChange={set("caCertificate")} placeholder="-----BEGIN CERTIFICATE-----" />
                    </FormRow>
                  ) : e.value === "pinned" ? (
                    <PinnedCertificate protection={protection} setProtection={setProtection} server={server} />
                  ) : (
                    <div className="space-y-2">
                      <p className="rounded-md bg-warn-subtle px-3 py-2 text-[13px] text-warn">
                        Anybody who can listen on the network between the two servers can read the data: projects,
                        vulnerabilities and users. They could also change it on the way.
                      </p>
                      <Checkbox checked={protection.acceptUnencrypted} onChange={(acceptUnencrypted) => setProtection({ acceptUnencrypted })} label="I accept that the data crosses the network unencrypted" />
                    </div>
                  )}
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
      <p className="mt-1 text-xs text-text-muted">The password is stored encrypted on this server.</p>
    </fieldset>
  );
}

function PinnedCertificate({ protection: { certificate, certificateConfirmed }, setProtection, server }: { protection: Protection; setProtection: ConnectionForm["setProtection"]; server: ConnectionForm["server"] }) {
  const fetched = useServerCertificate();
  const get = async () => {
    if (!server) return;
    const shown = await fetched.mutateAsync(server);
    // The one confirmed before stays confirmed.
    setProtection({ certificate: shown, certificateConfirmed: certificateConfirmed && certificate?.fingerprint === shown.fingerprint });
  };
  return (
    <div className="space-y-2">
      {certificate ? (
        <>
          <dl className="grid gap-x-3 gap-y-1 rounded-md border border-border-base bg-bg-raised px-3 py-2 text-[13px] sm:grid-cols-[7rem_1fr]">
            <CertificateLine name="For">{certificate.names.length > 0 ? certificate.names.join(", ") : certificate.subject}</CertificateLine>
            <CertificateLine name="Signed by">{certificate.issuer ?? "Itself"}</CertificateLine>
            <CertificateLine name="Valid">{formatDateTime(certificate.validFrom)} to {formatDateTime(certificate.validTo)}</CertificateLine>
            <CertificateLine name="SHA-256"><Fingerprint value={certificate.fingerprint} /></CertificateLine>
          </dl>
          <Checkbox checked={certificateConfirmed} onChange={(confirmed) => setProtection({ certificateConfirmed: confirmed })} label="The database team gave me the same SHA-256 fingerprint" />
        </>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={!server || fetched.isPending} onClick={() => void get().catch(() => undefined)}>
          {fetched.isPending ? "Asking the server…" : certificate ? "Get it again" : "Get the server's certificate"}
        </Button>
        <span className="text-xs text-text-muted">Only this certificate is accepted then. When it is renewed, confirm the new one.</span>
      </div>
      <FormError error={fetched.error} />
    </div>
  );
}

/** Breaks only between groups of eight pairs, so it can be compared by eye. */
function Fingerprint({ value }: { value: string }) {
  const pairs = value.split(":");
  return (
    <span className="font-mono text-xs">
      {[0, 8, 16, 24].map((i) => <span key={i} className="inline-block">{pairs.slice(i, i + 8).join(":")}{i < 24 ? ":" : ""}</span>)}
    </span>
  );
}

function CertificateLine({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-text-muted">{name}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

function NewConnection() {
  const form = useConnectionForm({ host: "", port: "5432", database: "sbom", user: "sbom", caCertificate: "", encryption: "ca", certificate: null }, false);
  const { connection } = form;
  const test = useTestDatabase();
  const [asking, setAsking] = useState(false);
  // A result is for what was tested, not for what was typed since.
  const tested = connection !== null && JSON.stringify(test.variables) === JSON.stringify(connection);
  const result = tested ? test.data : undefined;
  const failed = result?.checks.filter((c) => !c.ok).length ?? 0;
  return (
    <>
      <ConnectionFields form={form} passwordStored={false} />
      {result ? <Checks result={result} /> : null}
      <FormError error={tested ? test.error : null} />
      <details>
        <summary className="cursor-pointer text-[13px] font-medium">What to ask the database team for</summary>
        <pre className="mt-2 mb-2 rounded-md bg-bg-subtle px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap">{REQUEST}</pre>
        <CopyButton text={REQUEST} />
      </details>
      <div className="flex flex-wrap items-center gap-2">
        <Button variant={result?.ok ? "secondary" : "primary"} disabled={!connection || test.isPending} onClick={() => { if (connection) test.mutate(connection); }}>
          {test.isPending ? "Testing…" : result ? "Test again" : "Test connection"}
        </Button>
        <Button variant={result?.ok ? "primary" : "secondary"} disabled={!result?.ok} onClick={() => setAsking(true)}>Move the data…</Button>
        <span className="text-xs text-text-muted">
          {!result ? "The test changes nothing." : result.ok ? "Everything is ready." : `${failed} ${failed === 1 ? "thing" : "things"} to solve first. Nothing was changed.`}
        </span>
      </div>
      {asking && connection ? <MoveDialog to={{ host: connection.host, connection }} onClose={() => setAsking(false)} /> : null}
    </>
  );
}

/** `to`: the other server, or null for back to this one. */
function MoveDialog({ to, onClose }: { to: { host: string; connection: DatabaseConnectionInput } | null; onClose: () => void }) {
  const move = useMoveDatabase();
  const [backups, setBackups] = useState(false);
  const start = async () => {
    const { stopToken } = await move.mutateAsync(to ? { to: "external", connection: to.connection, backupsArranged: true } : { to: "here" });
    onClose();
    databaseMoveStarted(stopToken);
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={to ? `Move the Data to ${to.host}?` : "Move Back to This Server?"}
      footer={
        <>
          <Button onClick={onClose} disabled={move.isPending}>Cancel</Button>
          <Button variant="primary" disabled={move.isPending || (to !== null && !backups)} onClick={() => void start().catch(() => undefined)}>
            {move.isPending ? "Starting…" : to ? "Move the data" : "Move back"}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        <ol className="list-decimal space-y-1 pl-5">
          <li>The platform is paused: people see a message, and pipelines are told to try again.</li>
          <li>Everything is copied{to ? "" : ", including what was added since the last move"}.</li>
          <li>Every row is compared.</li>
          <li>Only when all is the same, the platform switches.</li>
        </ol>
        <p className="text-text-muted">
          The present database is only read, and stays as it is. If a step fails, the platform goes on with it.
        </p>
        {to ? <Checkbox checked={backups} onChange={setBackups} label="The database team makes backups of the new database" /> : null}
        <FormError error={move.error} />
      </div>
    </Modal>
  );
}

function MoveBack({ host }: { host: string }) {
  const [asking, setAsking] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button variant="primary" onClick={() => setAsking(true)}>Move back to this server…</Button>
      <span className="text-xs text-text-muted">Copies everything from {host}. That database is not deleted.</span>
      {asking ? <MoveDialog to={null} onClose={() => setAsking(false)} /> : null}
    </div>
  );
}

function InUse({ external }: { external: NonNullable<DatabaseStatus["external"]> }) {
  const test = useTestDatabase();
  const [changing, setChanging] = useState(false);
  return (
    <>
      <p className="text-sm">
        Database <strong>{external.database}</strong> on <strong>{external.host}</strong>, port {external.port}, user <strong>{external.user}</strong>, since {formatDateTime(external.since)}.{" "}
        {external.encryption === "none" ? "The connection is not encrypted." : external.encryption === "pinned" ? "Encrypted, only the confirmed certificate is accepted." : "Encrypted, certificate checked."}
      </p>
      {test.data ? <Checks result={test.data} /> : null}
      <FormError error={test.error} />
      <div className="flex flex-wrap items-center gap-2">
        <Button disabled={test.isPending} onClick={() => test.mutate(undefined)}>{test.isPending ? "Testing…" : "Test connection"}</Button>
        <Button onClick={() => setChanging(true)}>Change the connection…</Button>
      </div>
      <p className="text-xs text-text-muted">
        Your database team makes the backups of this database. The platform still saves its own copy every night and before
        every update.
      </p>
      {changing ? <ChangeDialog external={external} onClose={() => setChanging(false)} /> : null}
    </>
  );
}

function ChangeDialog({ external, onClose }: { external: NonNullable<DatabaseStatus["external"]>; onClose: () => void }) {
  const form = useConnectionForm(
    { host: external.host, port: String(external.port), database: external.database, user: external.user, caCertificate: external.caCertificate, encryption: external.encryption, certificate: external.certificate },
    true,
  );
  const { connection } = form;
  const change = useChangeDatabaseConnection();
  const save = async () => {
    if (!connection || !(await change.mutateAsync(connection)).ok) return;
    onClose();
    serverRestarting();
  };
  return (
    <Modal
      open
      wide
      onClose={onClose}
      title="Change the Connection"
      footer={
        <>
          <Button onClick={onClose} disabled={change.isPending}>Cancel</Button>
          <Button variant="primary" disabled={!connection || change.isPending} onClick={() => void save().catch(() => undefined)}>
            {change.isPending ? "Testing…" : "Test and save"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-text-muted">
          For a new password, address, certificate or encryption of the same database. It is tested first. After saving, the platform
          restarts, which takes some seconds. To use another database, move the data.
        </p>
        <ConnectionFields form={form} passwordStored />
        {change.data && !change.data.ok ? <Checks result={change.data} /> : null}
        <FormError error={change.error} />
      </div>
    </Modal>
  );
}

function Previous({ list }: { list: PreviousDatabase[] }) {
  const [asked, setAsked] = useState<PreviousDatabase | null>(null);
  const remove = useDeletePreviousDatabase();
  return (
    <Card>
      <CardHeader title={list.length === 1 ? "Previous Database on This Server" : "Previous Databases on This Server"} />
      <ul className="divide-y divide-border-base">
        {list.map((p) => (
          <li key={p.name} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <span className="text-sm">
              As it was at the move on {formatDateTime(p.movedAt)}. Not used. Takes {formatBytes(p.sizeBytes)}.
            </span>
            <Button size="sm" onClick={() => { remove.reset(); setAsked(p); }}>Delete…</Button>
          </li>
        ))}
      </ul>
      {asked ? (
        <Modal
          open
          onClose={() => setAsked(null)}
          title="Delete the Previous Database?"
          footer={
            <>
              <Button onClick={() => setAsked(null)}>Cancel</Button>
              <Button variant="danger" disabled={remove.isPending} onClick={() => void remove.mutateAsync(asked.name).then(() => setAsked(null)).catch(() => undefined)}>
                {remove.isPending ? "Deleting…" : "Delete"}
              </Button>
            </>
          }
        >
          <div className="space-y-3 text-sm">
            <p>
              The data as it was on {formatDateTime(asked.movedAt)} is deleted for good, and {formatBytes(asked.sizeBytes)} become free.
              The database in use is not touched.
            </p>
            <FormError error={remove.error} />
          </div>
        </Modal>
      ) : null}
    </Card>
  );
}
