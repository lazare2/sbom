import { useEffect, useState } from "react";
import {
  defaultDirectoryPort,
  type DirectoryConnectionInput,
  type DirectoryDiagnosis,
  type DirectoryEmailAttribute,
  type DirectorySecurity,
  type DirectorySyncPerson,
  type DirectorySyncPlan,
  type DirectorySyncRun,
} from "@sbom/shared";
import {
  useDirectoryGroups,
  useDirectorySettings,
  useDirectorySync,
  usePreviewSync,
  useRunSync,
  useSaveSyncSettings,
  useLinkSquad,
  useSaveDirectoryConnection,
  useTestDirectoryConnection,
  useUnlinkSquad,
} from "../../lib/directory.ts";
import { useSquads } from "../../lib/queries.ts";
import { useSetModuleEnabled } from "../../lib/mutations.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Mono,
  PageHeader,
  Select,
  Textarea,
  TextInput,
} from "../../components/ui.tsx";

/**
 * Administration > Directory: the organization's Active Directory, read so squad membership can
 * follow it. Read only: the platform searches, it never writes to the directory.
 *
 * Set up and tested here while the module is off; switched on here once the test passes.
 */
export function AdminDirectoryPage() {
  const settings = useDirectorySettings();
  return (
    <div className="space-y-4">
      <PageHeader
        title="Directory"
        subtitle="Connect your Active Directory so squads can follow its groups. Sign-in stays single sign-on."
      />
      {settings.isLoading ? (
        <LoadingBlock />
      ) : settings.error ? (
        <ErrorBanner error={settings.error} onRetry={() => void settings.refetch()} />
      ) : (
        <>
          <ConnectionCard />
          <SwitchCard />
          {settings.data?.enabled ? <SyncCard /> : null}
          {settings.data?.connection ? <SquadLinksCard enabled={settings.data.enabled} /> : null}
          {settings.data?.connection ? <GroupSearchCard /> : null}
        </>
      )}
    </div>
  );
}

function ConnectionCard() {
  const settings = useDirectorySettings();
  const save = useSaveDirectoryConnection();
  const test = useTestDirectoryConnection();
  const stored = settings.data?.connection ?? null;

  const [servers, setServers] = useState("");
  const [security, setSecurity] = useState<DirectorySecurity>("ldaps");
  const [allowUnencrypted, setAllowUnencrypted] = useState(false);
  const [port, setPort] = useState("636");
  const [baseDn, setBaseDn] = useState("");
  const [bindUser, setBindUser] = useState("");
  const [password, setPassword] = useState("");
  const [emailAttribute, setEmailAttribute] = useState<DirectoryEmailAttribute>("mail");
  const [caCertificate, setCaCertificate] = useState("");

  // Seeded when the stored connection arrives or changes, never on every render.
  useEffect(() => {
    if (!stored) return;
    setServers(stored.servers.join(", "));
    setSecurity(stored.security);
    setAllowUnencrypted(stored.allowUnencrypted);
    setPort(String(stored.port ?? defaultDirectoryPort(stored.security)));
    setBaseDn(stored.baseDn);
    setBindUser(stored.bindUser);
    setEmailAttribute(stored.emailAttribute);
    setCaCertificate(stored.caCertificate ?? "");
  }, [stored]);

  const serverList = servers.split(/[\s,;]+/).map((s) => s.trim()).filter((s) => s !== "");
  const passwordAvailable = password !== "" || (stored?.passwordConfigured ?? false);
  const plain = security === "plain";
  const complete =
    serverList.length > 0 &&
    baseDn.trim() !== "" &&
    bindUser.trim() !== "" &&
    passwordAvailable &&
    /^\d+$/.test(port) &&
    (!plain || allowUnencrypted);
  const changed =
    stored === null
      ? serverList.length > 0 || baseDn.trim() !== "" || bindUser.trim() !== "" || password !== ""
      : serverList.join(",") !== stored.servers.join(",") ||
        security !== stored.security ||
        allowUnencrypted !== stored.allowUnencrypted ||
        Number(port) !== (stored.port ?? defaultDirectoryPort(stored.security)) ||
        baseDn.trim() !== stored.baseDn ||
        bindUser.trim() !== stored.bindUser ||
        password !== "" ||
        emailAttribute !== stored.emailAttribute ||
        (plain ? "" : caCertificate.trim()) !== (stored.caCertificate ?? "");

  function form(): DirectoryConnectionInput {
    return {
      type: "ldap",
      preset: "active-directory",
      servers: serverList,
      security,
      port: Number(port),
      allowUnencrypted: plain && allowUnencrypted,
      baseDn: baseDn.trim(),
      bindUser: bindUser.trim(),
      ...(password === "" ? {} : { bindPassword: password }),
      emailAttribute,
      caCertificate: plain ? "" : caCertificate.trim(),
    };
  }

  async function onSave() {
    await save.mutateAsync(form());
    // Cleared only after the save succeeded, so a rejected save keeps what was typed.
    setPassword("");
    test.reset();
  }

  /** Changing the mode moves the port along, unless someone typed a port of their own. */
  function onSecurity(next: DirectorySecurity) {
    if (port === "" || Number(port) === defaultDirectoryPort(security)) setPort(String(defaultDirectoryPort(next)));
    setSecurity(next);
  }

  // A form with changes is tested as it is, without saving; otherwise the saved connection.
  const verdict = test.data ?? (changed ? null : settings.data?.lastTest ?? null);

  return (
    <Card>
      <CardHeader
        title="Active Directory Connection"
        subtitle="A read-only service account is enough: the platform never changes anything in the directory."
      />
      <div className="space-y-4 p-4 pt-0">
        <FormRow
          label="Connection"
          htmlFor="dir-security"
          hint="LDAPS and StartTLS are encrypted and check the server's certificate. Use plain only if your directory offers neither."
        >
          <Select
            id="dir-security"
            value={security}
            onChange={onSecurity}
            options={[
              { value: "ldaps", label: "LDAPS (port 636): encrypted" },
              { value: "starttls", label: "StartTLS (port 389): encrypted" },
              { value: "plain", label: "Plain LDAP (port 389): not encrypted" },
            ]}
          />
        </FormRow>

        {plain ? (
          <div className="space-y-2 rounded-md border border-warn bg-warn-subtle px-3 py-2 text-xs text-warn">
            <p>
              Not encrypted. The service account's password and everything read from the directory cross the network
              readable. Anyone who can watch that traffic can take the password.
            </p>
            <Checkbox
              checked={allowUnencrypted}
              onChange={setAllowUnencrypted}
              label="I understand, and accept a connection that is not encrypted"
            />
          </div>
        ) : null}

        <div className="grid gap-4 sm:grid-cols-[1fr_120px]">
          <FormRow
            label="Domain controllers"
            htmlFor="dir-servers"
            hint="Host names, comma-separated, tried in order: the first that answers is used. Use the names on their certificates."
          >
            <TextInput id="dir-servers" value={servers} onChange={setServers} placeholder="dc1.corp.example, dc2.corp.example" />
          </FormRow>
          <FormRow label="Port" htmlFor="dir-port" hint={security === "ldaps" ? "Usually 636" : "Usually 389"}>
            <TextInput id="dir-port" value={port} onChange={setPort} />
          </FormRow>
        </div>

        <FormRow label="Base DN" htmlFor="dir-base" hint="Where people and groups are searched: your domain, or an OU in it.">
          <TextInput id="dir-base" value={baseDn} onChange={setBaseDn} placeholder="DC=corp,DC=example" />
        </FormRow>

        <div className="grid gap-4 sm:grid-cols-2">
          <FormRow label="Service account" htmlFor="dir-user" hint="user@domain, DOMAIN\name or its DN. Read rights are enough.">
            <TextInput id="dir-user" value={bindUser} onChange={setBindUser} placeholder="svc-sbom@corp.example" autoComplete="off" />
          </FormRow>
          <FormRow
            label="Password"
            htmlFor="dir-password"
            hint={
              stored?.passwordConfigured
                ? "A password is stored. Leave this blank to keep it; it is never shown again."
                : "Stored encrypted. Ask for one that does not expire, or the sync stops when it does."
            }
          >
            <TextInput
              id="dir-password"
              type="password"
              value={password}
              onChange={setPassword}
              autoComplete="new-password"
              placeholder={stored?.passwordConfigured ? "•••••••• (stored)" : ""}
            />
          </FormRow>
        </div>

        <FormRow
          label="Email address in the directory"
          htmlFor="dir-email"
          hint="How a person here is matched to AD: the address single sign-on gives must be the one in this attribute."
        >
          <Select
            id="dir-email"
            value={emailAttribute}
            onChange={setEmailAttribute}
            options={[
              { value: "mail", label: "mail (the email address - usual)" },
              { value: "userPrincipalName", label: "userPrincipalName (the sign-in name)" },
            ]}
          />
        </FormRow>

        {plain ? null : (
          <FormRow
            label="CA certificate (optional)"
            htmlFor="dir-ca"
            hint="The certificates in the installation's ca folder are trusted already - your organization's root usually belongs there. Paste one here only if it is not."
          >
            <Textarea id="dir-ca" value={caCertificate} onChange={setCaCertificate} rows={3} placeholder="-----BEGIN CERTIFICATE-----" />
          </FormRow>
        )}

        <FormError error={save.error ?? test.error} />

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" disabled={!complete || !changed || save.isPending} onClick={() => void onSave()}>
            {save.isPending ? "Saving…" : "Save connection"}
          </Button>
          <Button
            disabled={!complete || test.isPending}
            onClick={() => void test.mutateAsync(changed ? form() : undefined).catch(() => undefined)}
          >
            {test.isPending ? "Testing…" : "Test connection"}
          </Button>
          {changed && complete ? (
            <span className="text-xs text-text-faint">Tests what is on the form. Nothing is saved until you click Save.</span>
          ) : null}
        </div>

        {verdict ? <Verdict verdict={verdict} /> : null}
      </div>
    </Card>
  );
}

function Verdict({ verdict }: { verdict: DirectoryDiagnosis }) {
  return (
    <div className="space-y-1 rounded-md border border-border-base p-3">
      <div className="flex items-center gap-2">
        <Badge tone={verdict.ok ? "ok" : "danger"}>{verdict.ok ? "Working" : "Failed"}</Badge>
        {verdict.ok && verdict.security === "plain" ? <Badge tone="warn">Not encrypted</Badge> : null}
        {verdict.saved === false ? <Badge tone="neutral">Not saved yet</Badge> : null}
        <span className="text-xs text-text-muted">{verdict.code}</span>
        <span className="text-xs text-text-faint">{new Date(verdict.at).toLocaleString()}</span>
      </div>
      <p className="text-sm text-text-base">{verdict.summary}</p>
      {verdict.hint ? <p className="text-xs text-text-muted">{verdict.hint}</p> : null}
      {verdict.detail ? (
        <p className="text-xs text-text-faint">
          <Mono>{verdict.detail}</Mono>
        </p>
      ) : null}
    </div>
  );
}

function SwitchCard() {
  const settings = useDirectorySettings();
  const setEnabled = useSetModuleEnabled();
  const enabled = settings.data?.enabled ?? false;
  const configured = settings.data?.connection !== null && settings.data?.connection !== undefined;
  return (
    <Card>
      <CardHeader
        title="Use The Directory"
        subtitle="Off until you switch it on. Off, nothing reads the directory and squads stay exactly as they are."
      />
      <div className="space-y-2 p-4 pt-0">
        <Checkbox
          checked={enabled}
          disabled={!configured || setEnabled.isPending}
          onChange={(on) => void setEnabled.mutateAsync({ id: "directory", enabled: on })}
          label="Directory module on"
        />
        {!configured ? <p className="text-xs text-text-faint">Save a connection first.</p> : null}
        <FormError error={setEnabled.error} />
      </div>
    </Card>
  );
}

/** Shows that the platform sees the directory's groups; squads will be linked to them. */
function GroupSearchCard() {
  const [q, setQ] = useState("");
  const term = useDebounced(q, 300);
  const groups = useDirectoryGroups(term);
  return (
    <Card>
      <CardHeader title="Find A Group" subtitle="Search the directory's groups by name, to check what the platform can see." />
      <div className="space-y-3 p-4 pt-0">
        <TextInput value={q} onChange={setQ} placeholder="At least two letters, e.g. Squad" ariaLabel="Search directory groups" />
        {term.trim().length < 2 ? null : groups.isLoading ? (
          <LoadingBlock />
        ) : groups.error ? (
          <ErrorBanner error={groups.error} onRetry={() => void groups.refetch()} />
        ) : (groups.data ?? []).length === 0 ? (
          <p className="text-sm text-text-muted">No group's name contains “{term.trim()}”.</p>
        ) : (
          <ul className="divide-y divide-border-base rounded-md border border-border-base">
            {groups.data!.map((g) => (
              <li key={g.id} className="px-3 py-2">
                <div className="text-sm font-medium text-text-base">{g.name}</div>
                <div className="text-xs break-all text-text-faint">
                  <Mono>{g.dn}</Mono>
                </div>
                {g.description ? <div className="text-xs text-text-muted">{g.description}</div> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

/**
 * Every squad and where its members come from. Linking needs the module on, because a linked
 * squad's members can no longer be changed by hand; unlinking always works and keeps the members.
 */
function SquadLinksCard({ enabled }: { enabled: boolean }) {
  const squads = useSquads();
  const unlink = useUnlinkSquad();
  const [picking, setPicking] = useState<string | null>(null);
  const list = [...(squads.data?.squads ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const linked = list.filter((s) => s.directoryLink).length;
  return (
    <Card>
      <CardHeader
        title="Squads"
        subtitle={`Link a squad to an AD group and its members come from that group. ${linked} of ${list.length} linked.`}
      />
      <div className="space-y-2 p-4 pt-0">
        {!enabled ? (
          <p className="text-xs text-text-faint">Switch the directory on above to link squads.</p>
        ) : null}
        <FormError error={unlink.error} />
        {squads.isLoading ? (
          <LoadingBlock />
        ) : list.length === 0 ? (
          <p className="text-sm text-text-muted">No squads yet. Create them under Administration → People & access → Squads.</p>
        ) : (
          <ul className="divide-y divide-border-base rounded-md border border-border-base">
            {list.map((squad) => (
              <li key={squad.id} className="px-3 py-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-text-base">{squad.name}</div>
                    <div className="text-xs text-text-muted">
                      {squad.directoryLink ? (
                        <>
                          Members from AD group <strong>{squad.directoryLink.groupName}</strong> · {squad.memberCount} now
                        </>
                      ) : (
                        <>Members set by hand · {squad.memberCount}</>
                      )}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    {enabled ? (
                      <Button size="sm" onClick={() => setPicking(picking === squad.id ? null : squad.id)}>
                        {picking === squad.id ? "Cancel" : squad.directoryLink ? "Change group" : "Link to a group…"}
                      </Button>
                    ) : null}
                    {squad.directoryLink ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={unlink.isPending}
                        onClick={() => {
                          if (window.confirm(`Unlink "${squad.name}"? Its ${squad.memberCount} members stay, and are then set by hand.`)) {
                            unlink.mutate(squad.id);
                          }
                        }}
                      >
                        Unlink
                      </Button>
                    ) : null}
                  </div>
                </div>
                {picking === squad.id ? <GroupPicker squadId={squad.id} squadName={squad.name} onDone={() => setPicking(null)} /> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

function GroupPicker({ squadId, squadName, onDone }: { squadId: string; squadName: string; onDone: () => void }) {
  const [q, setQ] = useState(squadName);
  const term = useDebounced(q, 300);
  const groups = useDirectoryGroups(term);
  const link = useLinkSquad();
  return (
    <div className="mt-2 space-y-2 rounded-md bg-bg-subtle p-2">
      <TextInput value={q} onChange={setQ} placeholder="Search AD groups by name" ariaLabel={`AD group for ${squadName}`} />
      <FormError error={link.error} />
      {term.trim().length < 2 ? null : groups.isLoading ? (
        <LoadingBlock />
      ) : groups.error ? (
        <ErrorBanner error={groups.error} onRetry={() => void groups.refetch()} />
      ) : (groups.data ?? []).length === 0 ? (
        <p className="text-xs text-text-muted">No group's name contains “{term.trim()}”.</p>
      ) : (
        <ul className="divide-y divide-border-base rounded-md border border-border-base bg-bg-raised">
          {groups.data!.map((g) => (
            <li key={g.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <div className="min-w-0">
                <div className="text-sm text-text-base">{g.name}</div>
                <div className="truncate text-[11px] text-text-faint">{g.dn}</div>
              </div>
              <Button
                size="sm"
                variant="primary"
                disabled={link.isPending}
                onClick={() => void link.mutateAsync({ squadId, groupId: g.id }).then(onDone)}
              >
                Link
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---- the sync ---------------------------------------------------------------------------------

const STATUS: Record<DirectorySyncRun["status"], { label: string; tone: "ok" | "warn" | "danger" | "neutral" }> = {
  applied: { label: "Applied", tone: "ok" },
  nothing_to_do: { label: "Up to date", tone: "ok" },
  held: { label: "Waiting for approval", tone: "warn" },
  failed: { label: "Failed", tone: "danger" },
};

/**
 * Sync now, the last run, and the nightly schedule. A run that would remove a lot - or the first
 * one - waits here with its plan until an administrator approves it.
 */
function SyncCard() {
  const sync = useDirectorySync();
  const preview = usePreviewSync();
  const run = useRunSync();
  const last = sync.data?.lastRun ?? null;
  const shown: DirectorySyncPlan | null = preview.data ?? (last?.status === "held" ? last.plan : null);
  const busy = run.isPending || sync.data?.running === true;
  const hour = sync.data
    ? `${String(sync.data.settings.hour).padStart(2, "0")}:00 server time (${sync.data.timeZone}); next run ${new Date(sync.data.nextRunAt).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })} your time`
    : "";
  return (
    <Card>
      <CardHeader
        title="Sync"
        subtitle={`Linked squads' members are made equal to their AD groups${hour ? `, every night at ${hour}` : ""}.`}
      />
      <div className="space-y-3 p-4 pt-0">
        {last ? (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge tone={STATUS[last.status].tone}>{STATUS[last.status].label}</Badge>
            <span className="text-text-muted">
              Last run {new Date(last.at).toLocaleString()} (
              {last.trigger === "nightly" ? "nightly" : last.trigger === "approval" ? "approved" : "by hand"})
              {last.plan && last.status === "applied" ? ` · ${last.plan.totals.add} added, ${last.plan.totals.remove} removed` : ""}
            </span>
          </div>
        ) : (
          <p className="text-sm text-text-muted">No sync has run yet. The first one waits for your approval.</p>
        )}
        {last?.status === "failed" && last.error ? <p className="text-sm text-danger">{last.error}</p> : null}

        <FormError error={run.error ?? preview.error} />
        <div className="flex flex-wrap gap-2">
          <Button
            variant="primary"
            disabled={busy}
            onClick={() => {
              preview.reset();
              run.mutate(false);
            }}
          >
            {busy ? "Syncing…" : "Sync now"}
          </Button>
          <Button disabled={busy || preview.isPending} onClick={() => preview.mutate()}>
            {preview.isPending ? "Checking…" : "Preview"}
          </Button>
        </div>

        {shown ? (
          <PlanView
            plan={shown}
            title={preview.data ? "What a sync would do now" : "This sync is waiting for your approval"}
            action={
              shown.holdReasons.length > 0 ? (
                <Button
                  variant="primary"
                  disabled={busy}
                  onClick={() => {
                    if (window.confirm("Apply these changes now?")) {
                      preview.reset();
                      run.mutate(true);
                    }
                  }}
                >
                  Approve and apply
                </Button>
              ) : null
            }
          />
        ) : null}
        {sync.data ? <SyncSettings /> : null}
      </div>
    </Card>
  );
}

function names(people: DirectorySyncPerson[], max = 12): string {
  const shown = people.slice(0, max).map((p) => p.email ?? p.name ?? "?");
  return shown.join(", ") + (people.length > max ? ` and ${people.length - max} more` : "");
}

function PlanView({ plan, title, action }: { plan: DirectorySyncPlan; title: string; action: React.ReactNode }) {
  const changed = plan.squads.filter((s) => s.add.length + s.remove.length > 0 || s.skipped);
  return (
    <div className="space-y-2 rounded-md border border-border-base p-3 text-sm">
      <div className="font-medium text-text-base">{title}</div>
      {plan.holdReasons.length > 0 ? (
        <ul className="list-disc space-y-0.5 pl-5 text-warn">
          {plan.holdReasons.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      ) : null}
      <p className="text-text-muted">
        {plan.totals.add} to add, {plan.totals.remove} to remove across {plan.squads.length} linked squad(s)
        {plan.newlyMatched > 0 ? `; ${plan.newlyMatched} account(s) matched to AD for the first time` : ""}.
      </p>
      {changed.length === 0 ? <p className="text-text-muted">Every linked squad already matches its group.</p> : null}
      {changed.map((s) => (
        <div key={s.squadId} className="rounded bg-bg-subtle p-2">
          <div className="font-medium">
            {s.squadName} <span className="font-normal text-text-faint">← {s.groupName} · {s.current} now</span>
          </div>
          {s.skipped ? <div className="text-xs text-warn">{s.skipped}</div> : null}
          {s.add.length > 0 ? <div className="text-xs text-ok">+ {names(s.add)}</div> : null}
          {s.remove.length > 0 ? <div className="text-xs text-danger">− {names(s.remove)}</div> : null}
        </div>
      ))}
      {plan.deactivate.length > 0 ? (
        <p className="text-xs text-danger">Disabled in AD, so their accounts are deactivated and signed out: {names(plan.deactivate)}</p>
      ) : null}
      {plan.emailUpdates.length > 0 ? (
        <p className="text-xs text-text-muted">
          Address changed in AD, followed here: {plan.emailUpdates.map((e) => `${e.from} → ${e.to}`).join(", ")}
        </p>
      ) : null}
      {plan.notInPlatform.length > 0 ? (
        <p className="text-xs text-text-muted">
          Not in the platform yet - they get their account and squads when they first sign in: {names(plan.notInPlatform)}
        </p>
      ) : null}
      {plan.noEmail.length > 0 ? (
        <p className="text-xs text-warn">No email in AD, so they cannot be matched: {names(plan.noEmail)}</p>
      ) : null}
      {plan.conflicts.length > 0 ? (
        <ul className="list-disc pl-5 text-xs text-danger">
          {plan.conflicts.map((c) => (
            <li key={c.email}>
              {c.email}: {c.reason}
            </li>
          ))}
        </ul>
      ) : null}
      {action}
    </div>
  );
}

function SyncSettings() {
  const sync = useDirectorySync();
  const save = useSaveSyncSettings();
  const stored = sync.data!.settings;
  const [hour, setHour] = useState(String(stored.hour));
  const [maxRemovals, setMaxRemovals] = useState(String(stored.maxRemovals));
  const [share, setShare] = useState(String(stored.maxSquadSharePct));
  useEffect(() => {
    setHour(String(stored.hour));
    setMaxRemovals(String(stored.maxRemovals));
    setShare(String(stored.maxSquadSharePct));
  }, [stored]);
  const valid = /^\d+$/.test(maxRemovals) && /^\d+$/.test(share) && Number(share) <= 100;
  const changed =
    Number(hour) !== stored.hour || Number(maxRemovals) !== stored.maxRemovals || Number(share) !== stored.maxSquadSharePct;
  return (
    <details className="rounded-md border border-border-base p-3">
      <summary className="cursor-pointer text-sm text-text-base">Schedule and safety limits</summary>
      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <FormRow label="Nightly at" htmlFor="sync-hour" hint={`Server time (${sync.data!.timeZone})`}>
          <Select
            id="sync-hour"
            value={hour}
            onChange={setHour}
            options={Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: `${String(h).padStart(2, "0")}:00` }))}
          />
        </FormRow>
        <FormRow label="Wait for approval above" htmlFor="sync-max" hint="people removed in one sync">
          <TextInput id="sync-max" value={maxRemovals} onChange={setMaxRemovals} />
        </FormRow>
        <FormRow label="or above this share of a squad" htmlFor="sync-share" hint="percent of its members">
          <TextInput id="sync-share" value={share} onChange={setShare} />
        </FormRow>
      </div>
      <p className="mt-2 text-xs text-text-faint">A sync that would leave a squad with nobody always waits, and so does the first one.</p>
      <FormError error={save.error} />
      <div className="mt-2">
        <Button
          disabled={!valid || !changed || save.isPending}
          onClick={() => save.mutate({ hour: Number(hour), maxRemovals: Number(maxRemovals), maxSquadSharePct: Number(share) })}
        >
          {save.isPending ? "Saving…" : "Save"}
        </Button>
      </div>
    </details>
  );
}
