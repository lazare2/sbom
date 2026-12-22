import { useMemo, useState } from "react";
import type { AutomaticEmail, EmailRecipientSelection, SaveAutomaticEmail } from "@sbom/shared";
import { hasRecipients, REPORT_RECIPIENT_LIMIT } from "@sbom/shared";
import {
  Button,
  Checkbox,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
  Select,
  Textarea,
  TextInput,
} from "../../../components/ui.tsx";
import { useEmailChoices, useEmailReach, useEmailTemplates, useSaveAutomaticEmail, useSendEmailTest } from "../../../lib/automaticEmails.ts";
import { useEnvironments } from "../../../lib/queries.ts";
import { useDebounced } from "../../../lib/useDebounced.ts";
import { Choice, PreviewModal, TestResult } from "./parts.tsx";

const NOBODY: EmailRecipientSelection = {
  usersMode: "none", squadsMode: "none", tribesMode: "none", userIds: [], squadIds: [], tribeIds: [],
  exceptUserIds: [], exceptSquadIds: [], exceptTribeIds: [], addresses: [],
};

/** What the form starts from: an email being edited, a copy, or nothing. */
export interface FormStart {
  id: string | null;
  from?: AutomaticEmail;
  name?: string;
  templateId?: string;
  environmentId?: string;
}

const TIMES = Array.from({ length: 48 }, (_, i) => `${String(Math.floor(i / 2)).padStart(2, "0")}:${i % 2 ? "30" : "00"}`);

export function EmailForm({ start, timeZone, ownAddress, onClose }: { start: FormStart; timeZone: string; ownAddress: string | null; onClose: () => void }) {
  const templates = useEmailTemplates();
  const environments = useEnvironments();
  const choices = useEmailChoices();
  const save = useSaveAutomaticEmail();
  const test = useSendEmailTest();
  const from = start.from;

  const [name, setName] = useState(start.name ?? from?.name ?? "");
  const [templateId, setTemplateId] = useState(start.templateId ?? from?.templateId ?? "");
  const [environmentId, setEnvironmentId] = useState(start.environmentId ?? from?.environmentId ?? "");
  const [who, setWho] = useState<EmailRecipientSelection>(from?.recipients ?? NOBODY);
  const [addressText, setAddressText] = useState((from?.recipients.addresses ?? []).join("\n"));
  const [addressesOn, setAddressesOn] = useState((from?.recipients.addresses.length ?? 0) > 0);
  const [sendTime, setSendTime] = useState(from?.sendTime ?? "08:00");
  const [weekdaysOnly, setWeekdaysOnly] = useState(from?.weekdaysOnly ?? true);
  const [skipEmpty, setSkipEmpty] = useState(from?.skipEmpty ?? true);
  const [includeExisting, setIncludeExisting] = useState(from?.includeExisting ?? true);
  const [showSkipped, setShowSkipped] = useState(false);
  const [preview, setPreview] = useState(false);

  const template = templates.data?.items.find((t) => t.id === templateId);
  const trigger = templates.data?.types.find((t) => t.type === template?.type)?.trigger;
  const environmentName = environments.data?.environments.find((e) => e.id === environmentId)?.name;

  const recipients = useMemo<EmailRecipientSelection>(
    () => ({
      ...who,
      addresses: addressesOn ? addressText.split(/[\s,;]+/).map((a) => a.trim()).filter(Boolean) : [],
    }),
    [who, addressesOn, addressText],
  );
  const badAddress = recipients.addresses.find((a) => !/^[^\s@]+@[^\s@]+$/.test(a));
  const askable = templateId !== "" && environmentId !== "" && hasRecipients(recipients) && !badAddress && recipients.addresses.length <= REPORT_RECIPIENT_LIMIT;
  const question = useDebounced(askable ? { templateId, environmentId, recipients } : null, 400);
  const reach = useEmailReach(question);
  const set = (patch: Partial<EmailRecipientSelection>) => setWho({ ...who, ...patch });

  const missing =
    name.trim() === "" ? "Enter a name" : !templateId ? "Choose a template" : !environmentId ? "Choose an environment" : !hasRecipients(recipients) ? "Choose at least one recipient" : null;

  async function submit() {
    const body: SaveAutomaticEmail = {
      name: name.trim(), templateId, environmentId, recipients, sendTime, weekdaysOnly: trigger === "daily" && weekdaysOnly,
      skipEmpty: trigger === "daily" && skipEmpty, includeExisting,
      // An email paused by a deleted environment starts again once it has a new one.
      enabled: start.id === null || from?.enabled === true || from?.paused != null,
    };
    try {
      await save.mutateAsync({ id: start.id, body });
      onClose();
    } catch {
      // Shown from the mutation's error.
    }
  }

  const loading = templates.isLoading || environments.isLoading || choices.isLoading;
  const failed = templates.error ?? environments.error ?? choices.error;
  const people = choices.data;

  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={start.id ? "Edit Automatic Email" : "Create Automatic Email"}
      footer={
        <>
          <Button disabled={!templateId} onClick={() => setPreview(true)}>
            Preview
          </Button>
          <Button
            disabled={!templateId || !environmentId || test.isPending || !ownAddress}
            title={ownAddress ? `Sends one test to ${ownAddress}` : "Your account has no notification email. Add one in Administration, Users."}
            onClick={() => test.mutate({ templateId, environmentId })}
          >
            {test.isPending ? "Sending…" : "Send test to me"}
          </Button>
          <Button variant="primary" disabled={missing !== null || !askable || save.isPending} title={missing ?? undefined} onClick={() => void submit()}>
            {save.isPending ? "Saving…" : start.id ? "Save" : "Create"}
          </Button>
        </>
      }
    >
      {loading ? (
        <LoadingBlock />
      ) : failed ? (
        <ErrorBanner error={failed} />
      ) : (
        <div className="space-y-4">
          <FormRow label="Name" htmlFor="ae-name">
            <TextInput id="ae-name" value={name} onChange={setName} placeholder="Daily summary for teams" />
          </FormRow>
          <div className="grid gap-3 sm:grid-cols-2 [&_button]:w-full">
            <FormRow label="Template" htmlFor="ae-template">
              <Select
                id="ae-template"
                value={templateId}
                onChange={setTemplateId}
                options={[...(templateId ? [] : [{ value: "", label: "Choose a template" }]), ...templates.data!.items.map((t) => ({ value: t.id, label: t.name }))]}
              />
            </FormRow>
            <FormRow label="Environment" htmlFor="ae-environment">
              <Select
                id="ae-environment"
                value={environmentId}
                onChange={setEnvironmentId}
                options={[
                  ...(environmentId ? [] : [{ value: "", label: "Choose an environment" }]),
                  ...environments.data!.environments.map((e) => ({ value: e.id, label: e.name })),
                ]}
              />
            </FormRow>
          </div>

          <div>
            <p className="mb-1 text-xs font-medium text-text-muted">Recipients</p>
            <div className="space-y-2">
              <Kind
                title="Users"
                noun="users"
                note="Sent to each person's notification email, with only what they can see"
                mode={who.usersMode}
                onMode={(usersMode) => set({ usersMode })}
                picked={who.usersMode === "all" ? who.exceptUserIds : who.userIds}
                onPick={(ids) => set(who.usersMode === "all" ? { exceptUserIds: ids } : { userIds: ids })}
                options={people!.users.map((u) => ({ id: u.id, name: u.name, detail: u.hasAddress ? (u.name === u.email ? "" : u.email) : "no notification email" }))}
                extra={
                  who.usersMode === "selected" ? (
                    <AddMany people={people!} onAdd={(ids) => set({ userIds: [...new Set([...who.userIds, ...ids])] })} />
                  ) : null
                }
              />
              <Kind
                title="Squads"
                noun="squads"
                note="Sent to the squad's own email address"
                mode={who.squadsMode}
                onMode={(squadsMode) => set({ squadsMode })}
                picked={who.squadsMode === "all" ? who.exceptSquadIds : who.squadIds}
                onPick={(ids) => set(who.squadsMode === "all" ? { exceptSquadIds: ids } : { squadIds: ids })}
                options={people!.squads.map((s) => ({ ...s, detail: s.hasAddress ? "" : "no email address" }))}
              />
              <Kind
                title="Tribes"
                noun="tribes"
                note="Sent to the tribe's own email address"
                mode={who.tribesMode}
                onMode={(tribesMode) => set({ tribesMode })}
                picked={who.tribesMode === "all" ? who.exceptTribeIds : who.tribeIds}
                onPick={(ids) => set(who.tribesMode === "all" ? { exceptTribeIds: ids } : { tribeIds: ids })}
                options={people!.tribes.map((t) => ({ ...t, detail: t.hasAddress ? "" : "no email address" }))}
              />
              <div className="space-y-2 rounded-lg border border-border-base p-3">
                <Checkbox checked={addressesOn} onChange={setAddressesOn} label="Other addresses" />
                {addressesOn ? (
                  <>
                    <Textarea rows={2} value={addressText} onChange={setAddressText} placeholder="security@example.com" />
                    {badAddress ? <p className="text-xs text-danger">{badAddress} is not an email address.</p> : null}
                    {recipients.addresses.length > REPORT_RECIPIENT_LIMIT ? (
                      <p className="text-xs text-danger">At most {REPORT_RECIPIENT_LIMIT} addresses.</p>
                    ) : null}
                    <p className="rounded-md bg-warn-subtle px-3 py-2 text-xs text-text-base">
                      These addresses receive the data of the <b>whole {environmentName ?? "chosen"} environment</b>.
                    </p>
                  </>
                ) : null}
              </div>
            </div>
          </div>

          {trigger === "daily" || trigger === "monthly" ? (
            <div>
              <p className="mb-1 text-xs font-medium text-text-muted">Schedule</p>
              <div className="grid gap-3 sm:grid-cols-2">
                {trigger === "daily" ? (
                  <Select
                    ariaLabel="Days"
                    value={weekdaysOnly ? "weekdays" : "every"}
                    onChange={(v) => setWeekdaysOnly(v === "weekdays")}
                    options={[
                      { value: "weekdays", label: "Weekdays only" },
                      { value: "every", label: "Every day" },
                    ]}
                  />
                ) : (
                  <p className="self-center text-sm">First working day of the month</p>
                )}
                <Select
                  ariaLabel="Time"
                  value={sendTime}
                  onChange={setSendTime}
                  options={(TIMES.includes(sendTime) ? TIMES : [sendTime, ...TIMES]).map((t) => ({ value: t, label: `${t} (${timeZone})` }))}
                />
              </div>
              <p className="mt-1 text-xs text-text-faint">
                {trigger === "monthly"
                  ? "Covers the month before."
                  : weekdaysOnly
                    ? "Covers the day before. Monday's email covers Friday to Sunday."
                    : "Covers the day before."}
              </p>
            </div>
          ) : null}
          {trigger === "daily" ? <Checkbox checked={skipEmpty} onChange={setSkipEmpty} label="Skip when there is nothing to report" /> : null}
          {trigger === "check" ? (
            <div>
              <Checkbox checked={includeExisting} onChange={setIncludeExisting} label="Also send the problems that are there already" />
              <p className="mt-1 text-xs text-text-faint">
                {includeExisting
                  ? "They arrive in one first email per recipient. After that, each problem is sent once per project."
                  : "Only problems found from now on are sent, once per project."}
              </p>
            </div>
          ) : null}

          {question && reach.data ? (
            <div className="rounded-lg bg-accent-subtle px-3 py-2.5 text-xs">
              <b>
                {reach.data.receiving} of {reach.data.total} will receive this.
              </b>{" "}
              {reach.data.reasons.length > 0 ? `${reach.data.reasons.map((r) => `${r.count} ${r.words}`).join(", ")}.` : ""}{" "}
              {reach.data.skipped.length > 0 ? (
                <button type="button" className="text-accent hover:underline" onClick={() => setShowSkipped(!showSkipped)}>
                  {showSkipped ? "Hide" : "Show who is skipped"}
                </button>
              ) : null}
              {showSkipped && reach.data.skipped.length > 0 ? (
                <ul className="mt-2 max-h-48 divide-y divide-border-base overflow-y-auto border-t border-border-base">
                  {reach.data.skipped.map((s, i) => (
                    <li key={i} className="grid grid-cols-2 gap-3 py-1.5">
                      <span className="break-words">{s.name}</span>
                      <span className="text-text-muted">{s.reason}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}
          {reach.error ? <ErrorBanner error={reach.error} /> : null}
          <TestResult test={test} />
          <FormError error={save.error} />
        </div>
      )}
      {preview ? (
        <PreviewModal
          title={`Preview: ${template?.name ?? ""}`}
          input={{ templateId, ...(environmentId ? { environmentId } : {}) }}
          onClose={() => setPreview(false)}
        />
      ) : null}
    </Modal>
  );
}

interface Option {
  id: string;
  name: string;
  detail: string;
}

/** Users, squads or tribes: none, all with exceptions, or picked ones. */
function Kind(props: {
  title: string;
  noun: string;
  note: string;
  mode: "none" | "all" | "selected";
  onMode: (mode: "none" | "all" | "selected") => void;
  picked: string[];
  onPick: (ids: string[]) => void;
  options: Option[];
  extra?: React.ReactNode;
}) {
  const { mode, noun } = props;
  return (
    <div className="space-y-2 rounded-lg border border-border-base p-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="min-w-20">
          <Checkbox checked={mode !== "none"} onChange={(on) => props.onMode(on ? "all" : "none")} label={props.title} />
        </span>
        {mode !== "none" ? (
          <Choice
            label={`Which ${noun}`}
            value={mode}
            onChange={props.onMode}
            options={[
              { value: "all", label: "All" },
              { value: "selected", label: "Selected" },
            ]}
          />
        ) : null}
        <span className="text-xs text-text-muted">{mode === "all" ? `Includes ${noun} added later` : props.note}</span>
      </div>
      {mode !== "none" ? (
        <>
          {mode === "all" ? <p className="text-xs text-text-muted">Except</p> : null}
          <Picker
            options={props.options}
            picked={props.picked}
            onPick={props.onPick}
            placeholder={mode === "all" ? `Search ${noun} to leave out` : `Search ${noun} to add`}
          />
          {props.extra}
        </>
      ) : null}
    </div>
  );
}

const SHOWN_CHIPS = 30;

function Picker({ options, picked, onPick, placeholder }: { options: Option[]; picked: string[]; onPick: (ids: string[]) => void; placeholder: string }) {
  const [term, setTerm] = useState("");
  const [all, setAll] = useState(false);
  const byId = new Map(options.map((o) => [o.id, o]));
  const needle = term.trim().toLowerCase();
  const found = needle ? options.filter((o) => !picked.includes(o.id) && `${o.name} ${o.detail}`.toLowerCase().includes(needle)) : [];
  const chips = all ? picked : picked.slice(0, SHOWN_CHIPS);
  return (
    <div className="space-y-2">
      {picked.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {chips.map((id) => (
            <span key={id} className="inline-flex items-center gap-1 rounded bg-accent-subtle px-2 py-0.5 text-xs text-accent">
              {byId.get(id)?.name ?? "Deactivated account"}
              <button type="button" aria-label={`Remove ${byId.get(id)?.name ?? "account"}`} onClick={() => onPick(picked.filter((x) => x !== id))}>
                ×
              </button>
            </span>
          ))}
          {picked.length > chips.length ? (
            <button type="button" className="text-xs text-accent hover:underline" onClick={() => setAll(true)}>
              and {picked.length - chips.length} more
            </button>
          ) : null}
        </div>
      ) : null}
      <TextInput value={term} onChange={setTerm} placeholder={placeholder} ariaLabel={placeholder} />
      {needle ? (
        <ul className="max-h-44 overflow-y-auto rounded-md border border-border-base">
          {found.slice(0, 50).map((o) => (
            <li key={o.id}>
              <button
                type="button"
                className="flex w-full flex-wrap justify-between gap-x-3 px-2.5 py-1.5 text-left text-xs hover:bg-bg-subtle"
                onClick={() => {
                  onPick([...picked, o.id]);
                  setTerm("");
                }}
              >
                <span>{o.name}</span>
                <span className="text-text-faint">{o.detail}</span>
              </button>
            </li>
          ))}
          {found.length === 0 ? <li className="px-2.5 py-1.5 text-xs text-text-faint">Nothing found.</li> : null}
          {found.length > 50 ? <li className="px-2.5 py-1.5 text-xs text-text-faint">and {found.length - 50} more: type more of the name</li> : null}
        </ul>
      ) : null}
    </div>
  );
}

/** Adds the people of a squad or with a role, as they are now. */
function AddMany({ people, onAdd }: { people: NonNullable<ReturnType<typeof useEmailChoices>["data"]>; onAdd: (ids: string[]) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        ariaLabel="Add everyone from a squad or with a role"
        value=""
        onChange={(v) => {
          const [kind, id] = v.split(":");
          onAdd(people.users.filter((u) => (kind === "role" ? u.role === id : u.squadIds.includes(id!))).map((u) => u.id));
        }}
        options={[
          { value: "", label: "Add everyone from…" },
          { value: "role:admin", label: "Role: Admin" },
          { value: "role:user", label: "Role: Member" },
          ...people.squads.map((s) => ({ value: `squad:${s.id}`, label: `Squad: ${s.name}` })),
        ]}
      />
      <span className="text-xs text-text-faint">Adds the people who are there now.</span>
    </div>
  );
}
