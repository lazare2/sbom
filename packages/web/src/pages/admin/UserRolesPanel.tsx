import { useEffect, useMemo, useState } from "react";
import type { RoleKey, UserRoles, UserSummary } from "@sbom/shared";
import { useRoleLabels, useSquads, useTribes, useUserRoles } from "../../lib/queries.ts";
import { useSetUserRoles } from "../../lib/mutations.ts";
import { Badge, Button, FormError, LoadingBlock, Modal } from "../../components/ui.tsx";
import { DEFAULT_ROLE_LABELS } from "@sbom/shared";

/** Highest first: the order the role cards are offered in, and how a person's role is named. */
const ORDER: RoleKey[] = ["member", "squad_lead", "tribe_manager", "admin"];

const ICON: Record<RoleKey, string> = {
  member: "M8 7a4 4 0 1 0 8 0a4 4 0 1 0-8 0M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1",
  squad_lead: "M12 2l3 6 6 .9-4.5 4.3 1 6.3L12 16.5 6.5 19.5l1-6.3L3 8.9 9 8z",
  tribe_manager: "M3 21h18M5 21V9l7-5 7 5v12M9 21v-6h6v6",
  admin: "M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z M9 12l2 2 4-4",
};

/** A person's role, named by the highest thing they hold. */
export function roleOf(r: { role: "admin" | "user"; managedTribes: unknown[]; squads: Array<{ isLead: boolean }> }): RoleKey {
  if (r.role === "admin") return "admin";
  if (r.managedTribes.length > 0) return "tribe_manager";
  if (r.squads.some((s) => s.isLead)) return "squad_lead";
  return "member";
}

function RoleIcon({ role, className = "size-4" }: { role: RoleKey; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className}>
      <path d={ICON[role]} />
    </svg>
  );
}

/**
 * One person's roles, edited in one place and saved as one decision: which role they hold, and
 * what it covers (the squads they lead, the tribes they manage), with the squads they are on.
 */
export function UserRolesPanel({ user, isSelf, onClose }: { user: UserSummary; isSelf: boolean; onClose: () => void }) {
  const current = useUserRoles(user.id);
  const labels = useRoleLabels();
  const label = (key: RoleKey) => labels.data?.roles.find((r) => r.key === key) ?? { key, ...DEFAULT_ROLE_LABELS[key] };
  const display = [user.firstName, user.lastName].filter(Boolean).join(" ") || user.email;

  return (
    <Modal open side onClose={onClose} title={`Roles · ${display}`}>
      {current.isLoading || !current.data ? (
        <LoadingBlock label="Loading roles" />
      ) : (
        <RolesForm initial={current.data.roles} user={user} isSelf={isSelf} label={label} onDone={onClose} />
      )}
    </Modal>
  );
}

/** What the Manage window's footer needs from the Role tab. */
export interface TabState {
  changes: string[];
  saving: boolean;
  error: unknown;
  submit: () => Promise<boolean>;
}

/**
 * The Role tab of a user's Manage window: the same form as the side panel, saved from the
 * window's footer (it reports its state through `onState`).
 */
export function UserRolesTab({ user, isSelf, onState }: { user: UserSummary; isSelf: boolean; onState: (s: TabState) => void }) {
  const current = useUserRoles(user.id);
  const labels = useRoleLabels();
  const label = (key: RoleKey) => labels.data?.roles.find((r) => r.key === key) ?? { key, ...DEFAULT_ROLE_LABELS[key] };
  if (current.isLoading || !current.data) return <LoadingBlock label="Loading roles" />;
  return (
    <div className="h-full overflow-y-auto px-5 py-4">
      {/* Keyed on what was saved, so a save starts the form again from the new roles. */}
      <RolesForm key={JSON.stringify(current.data.roles)} initial={current.data.roles} user={user} isSelf={isSelf} label={label} onDone={() => undefined} onState={onState} />
    </div>
  );
}

function RolesForm({
  initial,
  user,
  isSelf,
  label,
  onDone,
  onState,
}: {
  initial: UserRoles;
  user: UserSummary;
  isSelf: boolean;
  label: (key: RoleKey) => { name: string; description: string };
  onDone: () => void;
  /** Embedded in the Manage window: no buttons of its own; the window's footer saves. */
  onState?: (s: TabState) => void;
}) {
  const squadsQuery = useSquads();
  const tribesQuery = useTribes();
  const save = useSetUserRoles();

  const [role, setRole] = useState<RoleKey>(() => roleOf(initial));
  const [squads, setSquads] = useState(initial.squads);
  const [tribeIds, setTribeIds] = useState(initial.managedTribes.map((t) => t.id));
  const [tried, setTried] = useState(false);

  // Choosing Squad lead with nobody's squad led yet: make the squads they are on led, as a start.
  useEffect(() => {
    if (role === "squad_lead" && squads.length > 0 && !squads.some((s) => s.isLead)) {
      setSquads((list) => list.map((s) => ({ ...s, isLead: true })));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [role]);

  const allSquads = squadsQuery.data?.squads ?? [];
  const allTribes = tribesQuery.data?.tribes ?? [];
  const tribeName = (id: string) => allTribes.find((t) => t.id === id)?.name ?? "…";
  const squadTribes = (id: string) => allSquads.find((s) => s.id === id)?.tribes.map((t) => t.name) ?? [];

  const canLead = role !== "member";
  const showsTribes = role === "tribe_manager" || role === "admin";
  const led = canLead ? squads.filter((s) => s.isLead) : [];

  const problem =
    role === "squad_lead" && led.length === 0
      ? `Pick at least one squad they lead, or choose ${label("member").name}.`
      : role === "tribe_manager" && tribeIds.length === 0
        ? "Pick at least one tribe they manage."
        : null;

  // What saving takes away, said before it happens.
  const losing = useMemo(() => {
    const out: string[] = [];
    if (initial.role === "admin" && role !== "admin") out.push(label("admin").name);
    const lostLeads = initial.squads.filter((s) => s.isLead && !led.some((l) => l.id === s.id)).map((s) => s.name);
    if (lostLeads.length) out.push(`${label("squad_lead").name} of ${lostLeads.join(", ")}`);
    const keptTribes = showsTribes ? tribeIds : [];
    const lostTribes = initial.managedTribes.filter((t) => !keptTribes.includes(t.id)).map((t) => t.name);
    if (lostTribes.length) out.push(`${label("tribe_manager").name} of ${lostTribes.join(", ")}`);
    const lostSquads = initial.squads.filter((s) => !squads.some((x) => x.id === s.id)).map((s) => s.name);
    if (lostSquads.length) out.push(`membership of ${lostSquads.join(", ")}`);
    return out;
  }, [initial, role, led, squads, tribeIds, showsTribes, label]);

  const first = user.firstName ?? user.email.split("@")[0];
  const summary: string[] = [];
  if (role === "admin") summary.push("see every project and change every setting");
  if (showsTribes && tribeIds.length) {
    summary.push(`see every project in ${tribeIds.map(tribeName).join(", ")}, with My teams for all their squads`);
  }
  if (led.length) summary.push(`have My teams for ${led.map((s) => s.name).join(", ")}`);
  if (role !== "member" && (led.length || (showsTribes && tribeIds.length))) summary.push("accept risks on those projects");
  if (squads.length) summary.push(`see the projects of ${squads.map((s) => s.name).join(", ")}`);
  if (summary.length === 0) summary.push("see nothing yet: add them to a squad, or give them access under Access");

  const dirty =
    roleOf(initial) !== role ||
    JSON.stringify(initial.squads.map((s) => [s.id, s.isLead]).sort()) !== JSON.stringify(squads.map((s) => [s.id, canLead && s.isLead]).sort()) ||
    JSON.stringify([...initial.managedTribes.map((t) => t.id)].sort()) !== JSON.stringify((showsTribes ? [...tribeIds] : []).sort());

  async function submit(): Promise<boolean> {
    setTried(true);
    if (problem) return false;
    await save.mutateAsync({
      id: user.id,
      body: {
        role: role === "admin" ? "admin" : "user",
        squads: squads.map((s) => ({ id: s.id, isLead: canLead && s.isLead })),
        managedTribeIds: showsTribes ? tribeIds : [],
      },
    });
    onDone();
    return true;
  }

  // Tells the Manage window what saving would do, every time it changes.
  const stateKey = `${dirty}|${save.isPending}|${String(save.error)}|${losing.join(";")}|${role}`;
  useEffect(() => {
    onState?.({
      changes: dirty ? [losing.length ? `role changed (removes ${losing.length})` : "role changed"] : [],
      saving: save.isPending,
      error: save.error,
      submit,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stateKey, squads, tribeIds]);

  return (
    <div className="flex flex-col gap-6">
      {/* 1. The role */}
      <section aria-labelledby="role-heading">
        <h3 id="role-heading" className="mb-2 text-xs font-semibold tracking-wide text-text-muted uppercase">
          Role
        </h3>
        <div role="radiogroup" aria-labelledby="role-heading" className="grid gap-2 sm:grid-cols-2">
          {ORDER.map((key) => {
            const selected = role === key;
            // You cannot take away your own administrator role: the API refuses it.
            const locked = isSelf && initial.role === "admin" && key !== "admin";
            return (
              <button
                key={key}
                type="button"
                role="radio"
                aria-checked={selected}
                disabled={locked}
                onClick={() => setRole(key)}
                title={locked ? "You cannot remove your own administrator role." : undefined}
                className={`flex items-start gap-3 rounded-lg border p-3 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
                  selected
                    ? "border-accent bg-accent-subtle ring-1 ring-accent"
                    : "border-border-base bg-bg-raised hover:border-border-strong hover:bg-bg-subtle"
                }`}
              >
                <span
                  className={`mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-full ${
                    selected ? "bg-accent text-white" : "bg-bg-subtle text-text-muted"
                  }`}
                >
                  <RoleIcon role={key} />
                </span>
                <span className="min-w-0">
                  <span className={`block text-sm font-semibold ${selected ? "text-accent" : "text-text-base"}`}>
                    {label(key).name}
                  </span>
                  <span className="block text-xs text-text-muted">{label(key).description}</span>
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* 2. Tribes they manage */}
      {showsTribes ? (
        <section aria-labelledby="tribes-heading">
          <h3 id="tribes-heading" className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
            {role === "admin" ? `Also ${label("tribe_manager").name} of (optional)` : "Tribes they manage"}
          </h3>
          <p className="mb-2 text-xs text-text-muted">They count as lead of every squad in these tribes.</p>
          <div className="flex flex-wrap items-center gap-1.5">
            {tribeIds.map((id) => (
              <span key={id} className="inline-flex items-center gap-1 rounded-full bg-accent-subtle py-1 pr-1 pl-3 text-xs font-medium text-accent">
                {tribeName(id)}
                <button
                  type="button"
                  aria-label={`Remove ${tribeName(id)}`}
                  onClick={() => setTribeIds((l) => l.filter((x) => x !== id))}
                  className="rounded-full px-1.5 hover:bg-accent hover:text-white"
                >
                  ×
                </button>
              </span>
            ))}
            <AddPicker
              label="+ Add a tribe"
              options={allTribes.filter((t) => !tribeIds.includes(t.id)).map((t) => ({ id: t.id, name: t.name }))}
              onPick={(id) => setTribeIds((l) => [...l, id])}
            />
          </div>
        </section>
      ) : null}

      {/*
        3. Squads, and which of them they lead. In the Manage window, membership is edited under
        Access, so this shows only for the squad lead role, where it says which squads they lead.
      */}
      {!onState || role === "squad_lead" ? (
      <section aria-labelledby="squads-heading">
        <h3 id="squads-heading" className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
          Squads
        </h3>
        <p className="mb-2 text-xs text-text-muted">
          {canLead
            ? `On each squad, choose ${label("member").name} or ${label("squad_lead").name}.`
            : "The squads they work in."}
        </p>
        <ul className="divide-y divide-border-base rounded-lg border border-border-base">
          {squads.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium text-text-base">{s.name}</span>
                <span className="block text-[11px] text-text-faint">
                  {squadTribes(s.id).join(", ") || "no tribe"}
                  {s.directoryLinked ? " · members from the directory" : ""}
                </span>
              </span>
              {canLead ? (
                <div role="radiogroup" aria-label={`Role in ${s.name}`} className="inline-flex rounded-md bg-bg-subtle p-0.5">
                  {[false, true].map((lead) => (
                    <button
                      key={String(lead)}
                      type="button"
                      role="radio"
                      aria-checked={s.isLead === lead}
                      onClick={() => setSquads((l) => l.map((x) => (x.id === s.id ? { ...x, isLead: lead } : x)))}
                      className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                        s.isLead === lead ? "bg-bg-raised text-text-base shadow-sm" : "text-text-muted hover:text-text-base"
                      }`}
                    >
                      {lead ? label("squad_lead").name : label("member").name}
                    </button>
                  ))}
                </div>
              ) : null}
              <button
                type="button"
                disabled={s.directoryLinked}
                title={s.directoryLinked ? "This squad takes its members from the directory." : `Remove from ${s.name}`}
                aria-label={`Remove from ${s.name}`}
                onClick={() => setSquads((l) => l.filter((x) => x.id !== s.id))}
                className="rounded px-1.5 text-lg leading-none text-text-faint hover:bg-bg-subtle hover:text-danger disabled:opacity-30"
              >
                ×
              </button>
            </li>
          ))}
          {squads.length === 0 ? <li className="px-3 py-3 text-xs text-text-faint">Not on any squad yet.</li> : null}
        </ul>
        <div className="mt-2">
          <AddPicker
            label="+ Add to a squad"
            options={allSquads
              .filter((s) => !squads.some((x) => x.id === s.id) && s.directoryLink === null)
              .map((s) => ({ id: s.id, name: s.name, hint: s.tribes.map((t) => t.name).join(", ") }))}
            onPick={(id) => {
              const s = allSquads.find((x) => x.id === id)!;
              setSquads((l) => [...l, { id, name: s.name, isLead: role === "squad_lead", directoryLinked: false }]);
            }}
          />
        </div>
      </section>
      ) : null}

      {/* 4. What it adds up to */}
      <section className="rounded-lg border border-border-base bg-bg-subtle p-3">
        <div className="mb-1 flex items-center gap-2 text-sm font-semibold text-text-base">
          <RoleIcon role={role} className="size-4 text-accent" />
          After saving, {first} will
        </div>
        <ul className="list-disc space-y-0.5 pl-5 text-xs text-text-muted">
          {summary.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        {losing.length > 0 ? (
          <p className="mt-2 text-xs text-warn">
            <strong>Removes:</strong> {losing.join("; ")}.
          </p>
        ) : null}
      </section>

      {tried && problem ? <p className="text-xs font-medium text-danger">{problem}</p> : null}
      {onState ? null : <FormError error={save.error} />}

      {onState ? null : (
      <div className="sticky bottom-0 -mx-5 -mb-4 flex justify-end gap-2 border-t border-border-base bg-bg-raised px-5 py-3">
        <Button variant="ghost" onClick={onDone}>
          Cancel
        </Button>
        <Button variant="primary" onClick={() => void submit()} disabled={save.isPending}>
          {save.isPending ? "Saving…" : "Save changes"}
        </Button>
      </div>
      )}
    </div>
  );
}

/**
 * A compact "+ Add" control that opens a searchable list, so a long list of squads or tribes
 * never has to be scrolled through. Escape or picking an entry closes it.
 */
function AddPicker({
  label,
  options,
  onPick,
}: {
  label: string;
  options: Array<{ id: string; name: string; hint?: string }>;
  onPick: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  if (options.length === 0) return null;
  const needle = search.trim().toLowerCase();
  const shown = options.filter(
    (o) => needle === "" || o.name.toLowerCase().includes(needle) || (o.hint ?? "").toLowerCase().includes(needle),
  );
  return (
    <div className="relative">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="h-7 cursor-pointer rounded-full border border-dashed border-border-strong bg-bg-raised px-3 text-xs font-medium text-accent hover:border-accent"
      >
        {label}
      </button>
      {open ? (
        <div
          className="absolute left-0 z-30 mt-1 w-72 rounded-md border border-border-strong bg-bg-raised p-2 shadow-lg"
          onKeyDown={(e) => {
            if (e.key === "Escape") setOpen(false);
          }}
        >
          <input
            autoFocus
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search…"
            aria-label={`Search: ${label}`}
            className="mb-1.5 h-8 w-full rounded-md border border-border-strong bg-bg-raised px-2 text-xs text-text-base"
          />
          <ul className="max-h-60 overflow-y-auto">
            {shown.length === 0 ? (
              <li className="p-2 text-[11px] text-text-faint">No match.</li>
            ) : (
              shown.map((o) => (
                <li key={o.id}>
                  <button
                    type="button"
                    className="flex w-full items-baseline justify-between gap-2 rounded px-2 py-1.5 text-left text-xs text-text-base hover:bg-bg-subtle"
                    onClick={() => {
                      onPick(o.id);
                      setOpen(false);
                      setSearch("");
                    }}
                  >
                    <span>{o.name}</span>
                    {o.hint ? <span className="text-[11px] text-text-faint">{o.hint}</span> : null}
                  </button>
                </li>
              ))
            )}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/** The role column of the users table: each role's name, with what it covers in small type beneath. */
export function RoleChips({ user, name, scopes = true }: { user: UserSummary; name: (key: RoleKey) => string; /** False: the role only, without the squads or tribes it covers. */ scopes?: boolean }) {
  const role = roleOf(user);
  const led = user.squads.filter((s) => s.isLead).map((s) => s.name);
  const line = (tone: "accent" | "info" | "ok" | "neutral", label: string, scope?: string) => (
    <div>
      <Badge tone={tone}>{label}</Badge>
      {scope && scopes ? <div className="mt-0.5 max-w-44 text-[11px] leading-tight text-text-muted">{scope}</div> : null}
    </div>
  );
  return (
    <div className="flex flex-col items-start gap-1.5">
      {role === "admin" ? line("accent", name("admin")) : null}
      {user.managedTribes.length > 0
        ? line("info", name("tribe_manager"), user.managedTribes.map((t) => t.name).join(", "))
        : null}
      {led.length > 0 ? line("ok", name("squad_lead"), led.join(", ")) : null}
      {role === "member" ? line("neutral", name("member")) : null}
    </div>
  );
}
