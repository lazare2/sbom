import { createContext, useContext, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { useSearchParams } from "react-router";
import {
  defaultDirectoryPort,
  type DirectoryConnectionInput,
  type DirectoryDiagnosis,
  type DirectoryEmailAttribute,
  type DirectoryGroupCandidate,
  type DirectoryGroupHit,
  type DirectoryHitPage,
  type DirectoryPersonHit,
  type DirectorySecurity,
  type DirectorySyncPerson,
  type DirectorySyncPlan,
  type DirectorySyncRun,
} from "@sbom/shared";
import {
  useApproveCandidate,
  useCandidates,
  useDirectoryGroup,
  useDirectoryPerson,
  useDirectorySearch,
  useDirectorySettings,
  useDismissCandidate,
  useRulePreview,
  useDirectorySync,
  usePreviewSync,
  useRunSync,
  useSaveSyncSettings,
  useSaveDirectoryConnection,
  useTestDirectoryConnection,
  useSetPasswordSignIn,
  useDetectBaseDn,
} from "../../lib/directory.ts";
import { useSquads } from "../../lib/queries.ts";
import { useSetModuleEnabled } from "../../lib/mutations.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import {
  Badge,
  Button,
  Card,
  InfoTip,
  Checkbox,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Mono,
  PageHeader,
  Pagination,
  Select,
  Textarea,
  TextInput,
} from "../../components/ui.tsx";

/**
 * The page's two columns: the list of parts on the left and the chosen part on the right. Each
 * part (a Section) puts its entry into the list and, when chosen, its body into the pane. The parts
 * stay mounted while another is shown, so a half-filled form keeps what was typed.
 */
interface Panes {
  selected: string;
  select: (id: string) => void;
  list: HTMLElement | null;
  pane: HTMLElement | null;
}
const PanesContext = createContext<Panes | null>(null);

/** The parts in list order: the address remembers the chosen one as ?part=. */
const PARTS = ["search", "connection", "switch", "password", "rule", "waiting", "sync"] as const;
type Part = (typeof PARTS)[number];

/** One part of the Directory page: an entry in the list on the left, its body on the right when chosen. */
function Section(props: {
  id: Part;
  title: string;
  subtitle: React.ReactNode;
  summary?: React.ReactNode;
  /** Greyed in the list: what has to happen before this part can be used. */
  unavailable?: string;
  children?: React.ReactNode;
}) {
  const panes = useContext(PanesContext);
  if (!panes?.list || !panes.pane) return null;
  const active = panes.selected === props.id;
  return (
    <>
      {createPortal(
        <button
          type="button"
          aria-current={active ? "true" : undefined}
          onClick={() => panes.select(props.id)}
          style={{ order: PARTS.indexOf(props.id) }}
          className={`flex w-full min-w-0 flex-col items-start gap-0.5 rounded-md px-3 py-2.5 text-left transition-colors ${
            active ? "bg-accent-subtle" : "hover:bg-bg-subtle"
          }`}
        >
          <span
            className={`text-sm font-medium ${active ? "text-accent" : props.unavailable ? "text-text-faint" : "text-text-base"}`}
          >
            {props.title}
          </span>
          <span className="flex max-w-full min-w-0 items-center gap-1 truncate text-xs text-text-muted">
            {props.unavailable ? <span className="text-text-faint">{props.unavailable}</span> : props.summary}
          </span>
        </button>,
        panes.list,
      )}
      {active
        ? createPortal(
            <Card>
              <div className="flex items-center gap-2 border-b border-border-base px-4 py-3">
                <h2 className="min-w-0 flex-1 text-sm font-semibold text-text-base">{props.title}</h2>
                <InfoTip>{props.subtitle}</InfoTip>
              </div>
              <div className="pt-3">
                {props.unavailable ? <p className="p-4 pt-0 text-sm text-text-muted">{props.unavailable}.</p> : props.children}
              </div>
            </Card>,
            panes.pane,
          )
        : null}
    </>
  );
}

const SECURITY_LABEL: Record<DirectorySecurity, string> = { ldaps: "LDAPS", starttls: "StartTLS", plain: "plain LDAP, not encrypted" };

function connectionSummary(
  stored: { servers: string[]; security?: DirectorySecurity } | null,
  lastTest: DirectoryDiagnosis | null,
): React.ReactNode {
  if (!stored) return "Not set up";
  return (
    <>
      {lastTest ? <Badge tone={lastTest.ok ? "ok" : "danger"}>{lastTest.ok ? "Connected" : "Last test failed"}</Badge> : "Not tested"}
      {" "}
      {stored.servers.join(", ")} · {SECURITY_LABEL[stored.security ?? "ldaps"]}
    </>
  );
}

/**
 * Administration > Directory: the organization's Active Directory, read so squad membership can
 * follow it. Read only: the platform searches, it never writes to the directory.
 *
 * Set up and tested here while the module is off; switched on here once the test passes.
 */
export function AdminDirectoryPage() {
  const settings = useDirectorySettings();
  const [params, setParams] = useSearchParams();
  const [list, setList] = useState<HTMLElement | null>(null);
  const [pane, setPane] = useState<HTMLElement | null>(null);
  const connected = !!settings.data?.connection;
  const enabled = settings.data?.enabled ?? false;
  const asked = params.get("part");
  // Searching is what the page is opened for most, once there is a connection to search.
  const selected: Part = PARTS.includes(asked as Part) ? (asked as Part) : connected ? "search" : "connection";
  const select = (id: string) =>
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        next.set("part", id);
        return next;
      },
      { replace: true },
    );
  const needsOn = "Switch the directory on first";
  return (
    <div className="space-y-4">
      <PageHeader
        title="Directory"
        subtitle="Connect your Active Directory so squads follow its groups."
      />
      {settings.isLoading ? (
        <LoadingBlock />
      ) : settings.error ? (
        <ErrorBanner error={settings.error} onRetry={() => void settings.refetch()} />
      ) : (
        <PanesContext.Provider value={{ selected, select, list, pane }}>
          <div className="grid items-start gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
            <Card>
              <nav ref={setList} aria-label="Directory" className="flex flex-col gap-0.5 p-1.5" />
            </Card>
            <div ref={setPane} className="min-w-0" />
          </div>
          {connected ? (
            <SearchCard />
          ) : (
            <Section id="search" title="Search" subtitle="Find people and groups in AD." unavailable="Save a connection first" />
          )}
          <ConnectionCard />
          <SwitchCard />
          <PasswordSignInCard />
          {enabled ? <RuleCard /> : <Section id="rule" title="Squad Groups" subtitle="Which AD groups are squads." unavailable={needsOn} />}
          {enabled ? (
            <WaitingCard />
          ) : (
            <Section id="waiting" title="Waiting For Approval" subtitle="AD groups that match the rule and have no squad yet." unavailable={needsOn} />
          )}
          {enabled ? <SyncCard /> : <Section id="sync" title="Sync" subtitle="Linked squads get their AD groups' members." unavailable={needsOn} />}
        </PanesContext.Provider>
      )}
    </div>
  );
}

function ConnectionCard() {
  const settings = useDirectorySettings();
  const save = useSaveDirectoryConnection();
  const test = useTestDirectoryConnection();
  const detect = useDetectBaseDn();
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
    <Section
      id="connection"
      title="Active Directory Connection"
      subtitle={"A read-only service account is enough: the platform never changes anything in the directory."}
      summary={connectionSummary(stored, settings.data?.lastTest ?? null)}
    >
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

        <FormRow
          label="Base DN"
          htmlFor="dir-base"
          hint="Where people and groups are searched: your domain written as DC= parts (corp.example.com is DC=corp,DC=example,DC=com), or an OU in it. Detect asks the server."
        >
          <div className="flex items-center gap-2">
            <div className="min-w-0 flex-1">
              <TextInput id="dir-base" value={baseDn} onChange={setBaseDn} placeholder="DC=corp,DC=example,DC=com" />
            </div>
            <Button
              size="sm"
              disabled={detect.isPending || (serverList.length === 0 && !stored)}
              title="Ask the AD server for its domain"
              onClick={() =>
                void detect
                  .mutateAsync(serverList.length > 0 ? { ...form(), baseDn: baseDn.trim() } : undefined)
                  .then((r) => {
                    if (r.ok && r.baseDn) setBaseDn(r.baseDn);
                  })
                  .catch(() => undefined)
              }
            >
              {detect.isPending ? "Asking…" : "Detect"}
            </Button>
          </div>
          {detect.data ? (
            detect.data.ok && detect.data.baseDn ? (
              <p className="mt-1.5 text-[11px] text-text-muted">
                Filled in from {detect.data.server}. Narrow it to an OU if you like.
              </p>
            ) : (
              <div className="mt-1.5 rounded-md border border-danger/40 bg-danger-subtle p-2 text-xs text-danger">
                <strong>{detect.data.message}</strong>
                {detect.data.hint ? <span className="mt-0.5 block text-text-muted">{detect.data.hint}</span> : null}
              </div>
            )
          ) : null}
          <FormError error={detect.error} />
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
    </Section>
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
        <p className="whitespace-pre-line break-words text-xs text-text-faint">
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
    <Section
      id="switch"
      title="Use The Directory"
      subtitle={"Off until you switch it on. Off, nothing reads the directory and squads stay exactly as they are."}
      summary={enabled ? <Badge tone="ok">On</Badge> : <Badge tone="neutral">Off</Badge>}
    >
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
    </Section>
  );
}

const BLOCKED_BY: Record<string, string> = {
  module_off: "Not working: the directory module is off.",
  no_connection: "Not working: no saved AD connection.",
  plain_not_confirmed: "Not working: the connection is plain (unencrypted) and the box below is not ticked.",
};

/** Signing in on the login form with the AD user name and password. */
function PasswordSignInCard() {
  const settings = useDirectorySettings();
  const save = useSetPasswordSignIn();
  const current = settings.data?.passwordSignIn;
  const plain = (settings.data?.connection?.security ?? "ldaps") === "plain";
  const [plainConfirmed, setPlainConfirmed] = useState<boolean | null>(null);
  const confirmed = plainConfirmed ?? current?.plainConfirmed ?? false;
  if (!settings.data || !current) return null;
  const summary = current.working ? (
    <Badge tone="ok">On</Badge>
  ) : current.enabled ? (
    <Badge tone="warn">On, not working</Badge>
  ) : (
    <Badge tone="neutral">Off</Badge>
  );
  return (
    <Section
      id="password"
      title="Sign In With AD Password"
      subtitle={
        "People sign in on the login form with their Windows user name (alice, CORP\\alice or their email) and AD password. " +
        "Accounts with a platform password keep using it. After 5 wrong passwords a person must wait 15 minutes."
      }
      summary={summary}
    >
      <div className="space-y-3 p-4 pt-0">
        <Checkbox
          checked={current.enabled}
          disabled={save.isPending || !settings.data.connection || (plain && !confirmed && !current.enabled)}
          onChange={(on) => void save.mutateAsync({ enabled: on, plainConfirmed: confirmed })}
          label="Let people sign in with their AD user name and password"
        />
        {current.enabled && current.blockedBy ? <p className="text-xs text-warn">{BLOCKED_BY[current.blockedBy]}</p> : null}
        <div className="rounded-md border border-warn bg-warn-subtle px-3 py-2 text-xs text-text-base">
          This checks only the AD password. The second step that single sign-on may ask for (a code or an app prompt)
          does not apply here.
        </div>
        {plain ? (
          <div className="space-y-1">
            <Checkbox
              checked={confirmed}
              disabled={save.isPending}
              onChange={(on) => {
                setPlainConfirmed(on);
                // Unticking while it is on switches it off: plain without consent is not allowed.
                if (current.enabled || current.plainConfirmed) void save.mutateAsync({ enabled: on ? current.enabled : false, plainConfirmed: on });
              }}
              label="I accept that passwords cross the network unencrypted"
            />
            <p className="text-xs text-text-faint">
              The connection is plain LDAP on port 389, so anyone who can watch the network between this server and AD
              can read the passwords. StartTLS or LDAPS (under Connection) avoids that.
            </p>
          </div>
        ) : null}
        {!settings.data.connection ? <p className="text-xs text-text-faint">Save a connection first.</p> : null}
        <FormError error={save.error} />
      </div>
    </Section>
  );
}

/**
 * Searches AD live for people and groups, and shows what each is here. People and groups each
 * page on their own, 20 at a time; the server reads the matches once and keeps them while pages
 * are turned.
 */
function SearchCard() {
  const [q, setQ] = useState("");
  const term = useDebounced(q, 300);
  const [peoplePage, setPeoplePage] = useState(1);
  const [groupsPage, setGroupsPage] = useState(1);
  const found = useDirectorySearch(term, peoplePage, groupsPage);
  const [open, setOpen] = useState<{ kind: "person" | "group"; id: string } | null>(null);
  const people = found.data?.people;
  const groups = found.data?.groups;
  return (
    <Section id="search" title="Search" subtitle="Finds people and groups in AD as you type, and shows what each is here." summary="People and groups in AD">
      <div className="space-y-3 p-4 pt-0">
        <TextInput
          value={q}
          onChange={(v) => {
            setQ(v);
            setPeoplePage(1);
            setGroupsPage(1);
            setOpen(null);
          }}
          placeholder="Search the directory: name, email, sign-in name or group"
          ariaLabel="Search the directory"
        />
        {term.trim().length < 2 ? (
          <p className="text-sm text-text-muted">Type at least two letters.</p>
        ) : found.isLoading ? (
          <LoadingBlock />
        ) : found.error ? (
          <ErrorBanner error={found.error} onRetry={() => void found.refetch()} />
        ) : !people || !groups || people.total + groups.total === 0 ? (
          <p className="text-sm text-text-muted">Nobody and no group matches “{term.trim()}”.</p>
        ) : (
          <div className="grid items-start gap-4 xl:grid-cols-2">
            <HitList title="People" hits={people} onPage={setPeoplePage} fetching={found.isFetching}>
              {people.items.map((p) => (
                <HitRow
                  key={p.id}
                  active={open?.id === p.id}
                  onClick={() => setOpen(open?.id === p.id ? null : { kind: "person", id: p.id })}
                  title={p.name ?? p.email ?? p.login ?? p.id}
                  sub={[p.email, p.login].filter(Boolean).join(" · ")}
                  badge={<AccountBadge person={p} />}
                />
              ))}
            </HitList>
            <HitList title="Groups" hits={groups} onPage={setGroupsPage} fetching={found.isFetching}>
              {groups.items.map((g) => (
                <HitRow
                  key={g.id}
                  active={open?.id === g.id}
                  onClick={() => setOpen(open?.id === g.id ? null : { kind: "group", id: g.id })}
                  title={g.name}
                  sub={g.dn}
                  badge={<GroupBadge group={g} />}
                />
              ))}
            </HitList>
          </div>
        )}
        {open?.kind === "person" ? <PersonDetail id={open.id} onGroup={(id) => setOpen({ kind: "group", id })} /> : null}
        {open?.kind === "group" ? <GroupDetail id={open.id} onPerson={(id) => setOpen({ kind: "person", id })} /> : null}
      </div>
    </Section>
  );
}

/** One list of matches with its count, its page of rows, and the pages under it. */
function HitList(props: {
  title: string;
  hits: DirectoryHitPage<unknown>;
  onPage: (page: number) => void;
  fetching: boolean;
  children: React.ReactNode;
}) {
  const { hits } = props;
  const pages = Math.max(1, Math.ceil(hits.total / hits.pageSize));
  return (
    <div className="min-w-0">
      <div className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
        {props.title} ({hits.more ? `more than ${hits.total.toLocaleString()}` : hits.total.toLocaleString()})
      </div>
      {hits.total === 0 ? (
        <p className="text-xs text-text-faint">None.</p>
      ) : (
        <div className="rounded-md border border-border-base">
          <ul className="divide-y divide-border-base">{props.children}</ul>
          <Pagination
            page={hits.page}
            pageSize={hits.pageSize}
            total={hits.total}
            totalPages={pages}
            onPageChange={props.onPage}
            isFetching={props.fetching}
          />
        </div>
      )}
      {hits.more ? (
        <p className="mt-1 text-xs text-warn">
          Only the first {hits.total.toLocaleString()} are listed. Type more of the name to narrow the search.
        </p>
      ) : null}
    </div>
  );
}

function HitRow(props: { title: string; sub: string; badge: React.ReactNode; active: boolean; onClick: () => void }) {
  return (
    <li>
      <button
        type="button"
        onClick={props.onClick}
        className={`flex w-full items-center justify-between gap-3 px-3 py-1.5 text-left hover:bg-bg-subtle ${props.active ? "bg-accent-subtle" : ""}`}
      >
        <span className="min-w-0">
          <span className="block truncate text-sm text-text-base">{props.title}</span>
          <span className="block truncate text-[11px] text-text-faint">{props.sub}</span>
        </span>
        <span className="shrink-0">{props.badge}</span>
      </button>
    </li>
  );
}

/** Whether a directory person has an account here, and whether they have used it. */
function AccountBadge({ person }: { person: DirectoryPersonHit }) {
  if (!person.enabled) return <Badge tone="danger">Disabled in AD</Badge>;
  if (!person.account && person.addressTaken) {
    return <Badge tone="warn">Email used by another AD person's account</Badge>;
  }
  if (!person.account) return <Badge tone="neutral">Not in the platform yet</Badge>;
  if (!person.account.isActive) return <Badge tone="warn">Account deactivated</Badge>;
  if (!person.account.lastLoginAt) return <Badge tone="neutral">Never signed in</Badge>;
  return <Badge tone="ok">Signed in {new Date(person.account.lastLoginAt).toLocaleDateString()}</Badge>;
}

function GroupBadge({ group }: { group: DirectoryGroupHit }) {
  if (group.squad) {
    return <Badge tone={group.squad.status === "ok" ? "ok" : "warn"}>Squad: {group.squad.name}</Badge>;
  }
  if (group.waiting === "waiting") return <Badge tone="warn">Waiting for approval</Badge>;
  if (group.waiting === "dismissed") return <Badge tone="neutral">Dismissed</Badge>;
  return null;
}

function PersonDetail({ id, onGroup }: { id: string; onGroup: (id: string) => void }) {
  const detail = useDirectoryPerson(id);
  if (detail.isLoading) return <LoadingBlock />;
  if (detail.error) return <ErrorBanner error={detail.error} onRetry={() => void detail.refetch()} />;
  const d = detail.data!;
  return (
    <div className="space-y-3 rounded-md border border-border-base p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text-base">{d.person.name ?? d.person.email ?? d.person.login}</span>
        <AccountBadge person={d.person} />
      </div>
      <div className="text-xs text-text-muted">{[d.person.email ?? "no email in AD", d.person.login].filter(Boolean).join(" · ")}</div>
      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">Squads Here ({d.squads.length})</div>
          {d.squads.length === 0 ? (
            <p className="text-xs text-text-faint">
              {d.person.account ? "On no squad." : "None: they join their squads when they first sign in."}
            </p>
          ) : (
            <ul className="space-y-1">
              {d.squads.map((s) => (
                <li key={s.id} className="flex items-center gap-2">
                  <span>{s.name}</span>
                  <span className="text-xs text-text-faint">{s.source === "directory" ? "from AD" : "added by hand"}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <div className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">AD Groups ({d.groups.length})</div>
          {d.groups.length === 0 ? (
            <p className="text-xs text-text-faint">In no group.</p>
          ) : (
            <ul className="max-h-64 space-y-1 overflow-auto">
              {d.groups.map((g) => (
                <li key={g.id} className="flex items-center justify-between gap-2">
                  <button type="button" className="truncate text-left text-accent hover:underline" onClick={() => onGroup(g.id)}>
                    {g.name}
                  </button>
                  <GroupBadge group={g} />
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

function GroupDetail({ id, onPerson }: { id: string; onPerson: (id: string) => void }) {
  const detail = useDirectoryGroup(id);
  const [filter, setFilter] = useState("");
  if (detail.isLoading) return <LoadingBlock />;
  if (detail.error) return <ErrorBanner error={detail.error} onRetry={() => void detail.refetch()} />;
  const d = detail.data!;
  const lower = filter.trim().toLowerCase();
  const shown = d.members.filter(
    (m) => !lower || [m.name, m.email, m.login].some((v) => v?.toLowerCase().includes(lower)),
  );
  const noAccount = d.members.filter((m) => m.enabled && !m.account).length;
  return (
    <div className="space-y-2 rounded-md border border-border-base p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text-base">{d.group.name}</span>
        <GroupBadge group={d.group} />
      </div>
      <div className="text-[11px] break-all text-text-faint">{d.group.dn}</div>
      <p className="text-xs text-text-muted">
        {d.members.length} member(s), nested groups included; {noAccount} not in the platform yet.
      </p>
      {d.members.length > 10 ? (
        <TextInput value={filter} onChange={setFilter} placeholder="Filter members…" ariaLabel="Filter members" />
      ) : null}
      <ul className="max-h-80 divide-y divide-border-base overflow-auto rounded-md border border-border-base">
        {shown.slice(0, 300).map((m) => (
          <li key={m.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
            <button type="button" className="min-w-0 text-left" onClick={() => onPerson(m.id)}>
              <span className="block truncate text-sm text-accent hover:underline">{m.name ?? m.email ?? m.login}</span>
              <span className="block truncate text-[11px] text-text-faint">{[m.email, m.login].filter(Boolean).join(" · ")}</span>
            </button>
            <AccountBadge person={m} />
          </li>
        ))}
      </ul>
      {shown.length > 300 ? <p className="text-xs text-text-faint">The first 300 are listed; filter to find others.</p> : null}
    </div>
  );
}

// ---- the squad-group rule ---------------------------------------------------------------------

function isRegex(v: string): boolean {
  try {
    new RegExp(v);
    return true;
  } catch {
    return false;
  }
}

/** Which AD groups are squads: a pattern on the group name, tried on AD before it is saved. */
function RuleCard() {
  const sync = useDirectorySync();
  const save = useSaveSyncSettings();
  const preview = useRulePreview();
  const stored = sync.data?.settings ?? null;
  const [pattern, setPattern] = useState("");
  const [ignoreCase, setIgnoreCase] = useState(true);
  const [searchBase, setSearchBase] = useState("");
  useEffect(() => {
    if (!stored) return;
    setPattern(stored.groupPattern ?? "");
    setIgnoreCase(stored.groupPatternIgnoreCase);
    setSearchBase(stored.groupSearchBase ?? "");
  }, [stored]);
  if (!stored) return null;

  const valid = pattern.trim() === "" || isRegex(pattern.trim());
  const changed =
    (pattern.trim() || null) !== stored.groupPattern ||
    ignoreCase !== stored.groupPatternIgnoreCase ||
    (searchBase.trim() || null) !== stored.groupSearchBase;
  const rule = { pattern: pattern.trim(), ignoreCase, searchBase: searchBase.trim() || null };

  return (
    <Section
      id="rule"
      title="Squad Groups"
      subtitle={"Which AD groups are squads. Groups that match wait below for your approval; none becomes a squad on its own."}
      summary={stored.groupPattern ? <>Rule <Mono>{stored.groupPattern}</Mono></> : "No rule: squads are linked by hand only"}
    >
      <div className="space-y-3 p-4 pt-0">
        <div className="grid gap-4 sm:grid-cols-2">
          <FormRow
            label="Group name pattern"
            htmlFor="rule-pattern"
            hint="A regular expression. ^adm matches names starting with adm. Leave empty to link squads by hand only."
          >
            <TextInput id="rule-pattern" value={pattern} onChange={setPattern} placeholder="^adm" autoComplete="off" />
          </FormRow>
          <FormRow label="Only in this folder (optional)" htmlFor="rule-base" hint="An OU's DN. Empty: the whole base DN.">
            <TextInput id="rule-base" value={searchBase} onChange={setSearchBase} placeholder="OU=Teams,DC=corp,DC=example" />
          </FormRow>
        </div>
        <Checkbox checked={ignoreCase} onChange={setIgnoreCase} label="Ignore upper and lower case (as AD does)" />
        {!valid ? <p className="text-xs text-danger">This is not a valid regular expression.</p> : null}
        <FormError error={save.error ?? preview.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button disabled={!valid || rule.pattern === "" || preview.isPending} onClick={() => preview.mutate(rule)}>
            {preview.isPending ? "Looking…" : "Show matching groups"}
          </Button>
          <Button
            variant="primary"
            disabled={!valid || !changed || save.isPending}
            onClick={() =>
              void save
                .mutateAsync({ ...stored, groupPattern: rule.pattern || null, groupPatternIgnoreCase: ignoreCase, groupSearchBase: rule.searchBase })
                .then(() => preview.reset())
            }
          >
            {save.isPending ? "Saving…" : "Save rule"}
          </Button>
          {changed ? <span className="text-xs text-text-faint">The next sync lists the groups it matches below.</span> : null}
        </div>

        {preview.data ? (
          <div className="space-y-2 rounded-md border border-border-base p-3 text-sm">
            <p className="text-text-muted">
              {preview.data.matched} group(s) match, of {preview.data.scanned} read from AD
              {preview.data.prefix ? ` (only names starting with “${preview.data.prefix}” were read)` : ""}.
              {preview.data.matched > preview.data.groups.length ? ` The first ${preview.data.groups.length} are listed.` : ""}
            </p>
            {preview.data.groups.length > 0 ? (
              <ul className="max-h-80 divide-y divide-border-base overflow-auto rounded-md border border-border-base">
                {preview.data.groups.map((g) => (
                  <li key={g.id} className="flex items-center justify-between gap-3 px-3 py-1.5">
                    <div className="min-w-0">
                      <div className="text-sm text-text-base">{g.name}</div>
                      <div className="truncate text-[11px] text-text-faint">{g.dn}</div>
                    </div>
                    {g.squadName ? <Badge tone="ok">Squad: {g.squadName}</Badge> : <Badge tone="neutral">Would wait for approval</Badge>}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
      </div>
    </Section>
  );
}

/** Groups the rule found with no squad yet: make each a squad, give it to an existing squad, or dismiss it. */
function WaitingCard() {
  const [showDismissed, setShowDismissed] = useState(false);
  const waiting = useCandidates(false);
  const dismissed = useCandidates(true);
  const restore = useDismissCandidate();
  const list = waiting.data ?? [];
  const hidden = dismissed.data ?? [];
  return (
    <Section
      id="waiting"
      title="Waiting For Approval"
      subtitle={"AD groups that match the rule and have no squad yet. A squad made here starts in no tribe; add it to one under Squads."}
      summary={list.length ? <Badge tone="warn">{list.length} waiting</Badge> : "Nothing waiting"}
    >
      <div className="space-y-2 p-4 pt-0">
        {waiting.isLoading ? (
          <LoadingBlock />
        ) : waiting.error ? (
          <ErrorBanner error={waiting.error} onRetry={() => void waiting.refetch()} />
        ) : list.length === 0 ? (
          <p className="text-sm text-text-muted">Nothing waiting. New matching groups appear here after a sync.</p>
        ) : (
          <ul className="divide-y divide-border-base rounded-md border border-border-base">
            {list.map((c) => (
              <CandidateRow key={c.groupId} candidate={c} />
            ))}
          </ul>
        )}
        {hidden.length > 0 ? (
          <div className="text-xs">
            <button type="button" className="text-accent hover:underline" onClick={() => setShowDismissed((v) => !v)}>
              {showDismissed ? "Hide" : "Show"} {hidden.length} dismissed group(s)
            </button>
            {showDismissed ? (
              <ul className="mt-2 divide-y divide-border-base rounded-md border border-border-base">
                {hidden.map((c) => (
                  <li key={c.groupId} className="flex items-center justify-between gap-2 px-3 py-1.5">
                    <span className="text-sm text-text-muted">{c.groupName}</span>
                    <Button size="sm" variant="ghost" disabled={restore.isPending} onClick={() => restore.mutate({ groupId: c.groupId, restore: true })}>
                      Restore
                    </Button>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
      </div>
    </Section>
  );
}

function CandidateRow({ candidate }: { candidate: DirectoryGroupCandidate }) {
  const [mode, setMode] = useState<"new" | "existing" | null>(null);
  const [name, setName] = useState(candidate.groupName);
  const [squadId, setSquadId] = useState("");
  const approve = useApproveCandidate();
  const dismiss = useDismissCandidate();
  const squads = useSquads();
  // Squads with no group, or whose group is gone or no longer matches: those can take this one.
  const free = (squads.data?.squads ?? [])
    .filter((s) => !s.directoryLink || s.directoryLink.status !== "ok")
    .sort((a, b) => a.name.localeCompare(b.name));
  const busy = approve.isPending || dismiss.isPending;
  return (
    <li className="space-y-2 px-3 py-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-medium text-text-base">{candidate.groupName}</div>
          <div className="truncate text-[11px] text-text-faint">{candidate.groupDn}</div>
          {candidate.description ? <div className="text-xs text-text-muted">{candidate.description}</div> : null}
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant={mode === "new" ? "primary" : "secondary"} onClick={() => setMode(mode === "new" ? null : "new")}>
            Make a squad
          </Button>
          <Button size="sm" onClick={() => setMode(mode === "existing" ? null : "existing")} disabled={free.length === 0}>
            Use a squad I have
          </Button>
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => dismiss.mutate({ groupId: candidate.groupId })}>
            Dismiss
          </Button>
        </div>
      </div>
      {mode === "new" ? (
        <div className="flex flex-wrap items-end gap-2 rounded-md bg-bg-subtle p-2">
          <FormRow label="Squad name" htmlFor={`name-${candidate.groupId}`} hint="You can rename it later; the AD group's name stays visible.">
            <TextInput id={`name-${candidate.groupId}`} value={name} onChange={setName} />
          </FormRow>
          <Button
            variant="primary"
            disabled={busy || name.trim() === ""}
            onClick={() => approve.mutate({ groupId: candidate.groupId, body: name.trim() === candidate.groupName ? {} : { name: name.trim() } })}
          >
            {approve.isPending ? "Creating…" : "Create squad"}
          </Button>
        </div>
      ) : mode === "existing" ? (
        <div className="flex flex-wrap items-end gap-2 rounded-md bg-bg-subtle p-2">
          <FormRow
            label="Squad"
            htmlFor={`squad-${candidate.groupId}`}
            hint="Its members are handed to the group: the next sync removes those not in it, within the safety limits."
          >
            <Select
              id={`squad-${candidate.groupId}`}
              value={squadId}
              onChange={setSquadId}
              options={[{ value: "", label: "Choose a squad…" }, ...free.map((s) => ({
                  value: s.id,
                  label: s.directoryLink ? `${s.name} (instead of ${s.directoryLink.groupName})` : s.name,
                }))]}
            />
          </FormRow>
          <Button variant="primary" disabled={busy || squadId === ""} onClick={() => approve.mutate({ groupId: candidate.groupId, body: { squadId } })}>
            {approve.isPending ? "Linking…" : "Link"}
          </Button>
        </div>
      ) : null}
      <FormError error={approve.error ?? dismiss.error} />
    </li>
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
  const every = sync.data
    ? `every ${sync.data.settings.everyHours === 1 ? "hour" : `${sync.data.settings.everyHours} hours`} (next ${new Date(sync.data.nextRunAt).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })})`
    : "";
  return (
    <Section
      id="sync"
      title="Sync"
      subtitle={`Linked squads get their AD groups' members${every ? `, ${every}` : ""}, and each person's squads are updated when they sign in.`}
      summary={last ? `Last run ${new Date(last.at).toLocaleString()} · ${last.status.replace(/_/g, " ")}` : "Not run yet"}
    >
      <div className="space-y-3 p-4 pt-0">
        {last ? (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge tone={STATUS[last.status].tone}>{STATUS[last.status].label}</Badge>
            <span className="text-text-muted">
              Last run {new Date(last.at).toLocaleString()} (
              {last.trigger === "scheduled" || last.trigger === "nightly" ? "scheduled" : last.trigger === "approval" ? "approved" : "by hand"})
              {last.plan && last.status === "applied" ? ` · ${last.plan.totals.add} added, ${last.plan.totals.remove} removed` : ""}
              {last.status === "held" && last.addedWhileHeld ? ` · ${last.addedWhileHeld} added; removals wait for your approval` : ""}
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
    </Section>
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
      {plan.discovery ? (
        <p className="text-text-muted">
          Rule: {plan.discovery.matched} group(s) match, {plan.discovery.waiting} waiting for approval
          {plan.discovery.newlyWaiting.length > 0 ? ` (new: ${plan.discovery.newlyWaiting.slice(0, 10).join(", ")}${plan.discovery.newlyWaiting.length > 10 ? " …" : ""})` : ""}.
        </p>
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
  const [every, setEvery] = useState(String(stored.everyHours));
  const [maxRemovals, setMaxRemovals] = useState(String(stored.maxRemovals));
  const [share, setShare] = useState(String(stored.maxSquadSharePct));
  useEffect(() => {
    setEvery(String(stored.everyHours));
    setMaxRemovals(String(stored.maxRemovals));
    setShare(String(stored.maxSquadSharePct));
  }, [stored]);
  const valid = /^\d+$/.test(maxRemovals) && /^\d+$/.test(share) && Number(share) <= 100;
  const changed =
    Number(every) !== stored.everyHours || Number(maxRemovals) !== stored.maxRemovals || Number(share) !== stored.maxSquadSharePct;
  return (
    <details className="rounded-md border border-border-base p-3">
      <summary className="cursor-pointer text-sm text-text-base">How Often, and Safety Limits</summary>
      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <FormRow label="Sync every" htmlFor="sync-every" hint="Each person is also updated when they sign in">
          <Select
            id="sync-every"
            value={every}
            onChange={setEvery}
            options={[1, 2, 3, 4, 6, 8, 12, 24].map((h) => ({ value: String(h), label: h === 1 ? "hour" : `${h} hours` }))}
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
          onClick={() => save.mutate({ ...stored, everyHours: Number(every), maxRemovals: Number(maxRemovals), maxSquadSharePct: Number(share) })}
        >
          {save.isPending ? "Saving…" : "Save"}
        </Button>
      </div>
    </details>
  );
}
