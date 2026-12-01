import { useState } from "react";
import { createPortal } from "react-dom";
import type { AttributeDefinition, Attributes, TeamRef } from "@sbom/shared";
import { useSquads, useTribes } from "../lib/queries.ts";
import { SquadFormModal, TribeFormModal } from "./TeamForms.tsx";
import { Button, FormRow, Textarea, TextInput } from "./ui.tsx";

/**
 * The attribute editor: fields on the left, a searchable picker for the chosen field on the right.
 *
 * Driven entirely by the definitions rather than by a hardcoded squad/owner/severity form, so
 * adding "cost centre" in the admin panel makes a cost-centre field appear here with no code
 * change. Squad and tribe (the linked attributes) pick from the teams that exist, several at a
 * time, and offer to create a missing one; a select or yes/no attribute picks one value; free
 * text and numbers get a plain box in the right-hand panel.
 */
export function AttributeFields({
  definitions,
  values,
  onChange,
  idPrefix = "attr",
}: {
  definitions: AttributeDefinition[];
  values: Attributes;
  onChange: (next: Attributes) => void;
  idPrefix?: string;
}) {
  const [activeKey, setActiveKey] = useState<string | null>(null);
  if (definitions.length === 0) {
    return (
      <p className="text-xs text-text-muted">
        No attributes are defined. Add one under Admin → Attributes to start tagging applications.
      </p>
    );
  }
  const teams = definitions.filter((d) => d.linkedTo);
  const details = definitions.filter((d) => !d.linkedTo);
  // Opens on the first field as displayed (Ownership first), not the first definition.
  const active = definitions.find((d) => d.key === activeKey) ?? teams[0] ?? details[0]!;

  function set(key: string, value: string | number | boolean | null) {
    onChange({ ...values, [key]: value });
  }

  const fieldButton = (def: AttributeDefinition) => {
    const chips = displayValues(def, values[def.key]);
    const isActive = def.key === active.key;
    return (
      <button
        key={def.key}
        type="button"
        id={`${idPrefix}-${def.key}`}
        aria-pressed={isActive}
        onClick={() => setActiveKey(def.key)}
        className={`flex w-full flex-col items-start gap-1.5 rounded-md bg-bg-raised px-3 py-2 text-left hover:bg-bg-subtle ${
          isActive ? "border-2 border-accent" : "border border-border-strong"
        }`}
      >
        <span className="text-xs font-medium text-text-muted">
          {def.label}
          {def.isRequired ? <span className="text-warn"> (required)</span> : null}
        </span>
        <span className="flex min-h-5 flex-wrap gap-1">
          {chips.length === 0 ? (
            <span className="text-xs text-text-faint">Not set</span>
          ) : (
            chips.map((c) => (
              <span key={c} className="rounded bg-info-subtle px-1.5 py-0.5 text-xs text-info">
                {c}
              </span>
            ))
          )}
        </span>
      </button>
    );
  };

  return (
    <div className="grid gap-4 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <div className="flex flex-col gap-2">
        {teams.length > 0 ? (
          <p className="text-[11px] font-semibold uppercase tracking-wide text-text-faint">Ownership</p>
        ) : null}
        {teams.map(fieldButton)}
        {details.length > 0 ? (
          <p className={`text-[11px] font-semibold uppercase tracking-wide text-text-faint ${teams.length > 0 ? "mt-2" : ""}`}>
            {teams.length > 0 ? "Classification" : "Attributes"}
          </p>
        ) : null}
        {details.map(fieldButton)}
      </div>
      <div className="min-w-0">
        <FieldPanel
          key={active.key}
          def={active}
          raw={values[active.key]}
          onSet={(v) => set(active.key, v)}
          id={`${idPrefix}-${active.key}-input`}
        />
      </div>
    </div>
  );
}

/**
 * The labels of required attributes that have no value, for a form to refuse to submit with.
 * Inactive definitions are not shown on forms, so they are not counted.
 */
export function missingRequiredAttributes(definitions: AttributeDefinition[], values: Attributes): string[] {
  return definitions
    .filter((d) => d.isActive && d.isRequired)
    .filter((d) => {
      const v = values[d.key];
      return v === null || v === undefined || String(v).trim() === "";
    })
    .map((d) => d.label);
}

/** "payments, storefront" as a list, the same way the API reads it. */
function splitNames(value: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of value.split(",")) {
    const name = part.trim();
    if (name === "" || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    out.push(name);
  }
  return out;
}

/** What a field currently holds, as chips. */
function displayValues(def: AttributeDefinition, raw: unknown): string[] {
  if (raw === null || raw === undefined || raw === "") return [];
  if (def.linkedTo) return splitNames(String(raw));
  if (def.type === "boolean") return [raw === true ? "Yes" : "No"];
  return [String(raw)];
}

interface PickOption {
  id: string;
  name: string;
  meta?: string;
}

/** The right-hand panel for one field. */
function FieldPanel({
  def,
  raw,
  onSet,
  id,
}: {
  def: AttributeDefinition;
  raw: unknown;
  onSet: (v: string | number | boolean | null) => void;
  id: string;
}) {
  const squads = useSquads();
  const tribes = useTribes();
  const [creating, setCreating] = useState<string | null>(null);
  const asString = raw === null || raw === undefined ? "" : String(raw);

  const heading = (
    <p className="mb-2 text-sm font-semibold text-text-base">
      {def.linkedTo || def.type === "select" || def.type === "boolean" ? "Choose " : ""}
      {def.label}
    </p>
  );

  if (def.linkedTo) {
    const kind = def.linkedTo;
    const known: TeamRef[] = kind === "squad" ? (squads.data?.squads ?? []) : (tribes.data?.tribes ?? []);
    const loaded = kind === "squad" ? squads.isSuccess : tribes.isSuccess;
    const names = splitNames(asString);
    const canonical = (n: string) => known.find((t) => t.name.toLowerCase() === n.toLowerCase());
    const unknown = loaded ? names.filter((n) => !canonical(n)) : [];
    const options: PickOption[] = known.map((t) => ({
      id: t.name,
      name: t.name,
      meta: ((t as { tribes?: TeamRef[] }).tribes ?? []).map((x) => x.name).join(", ") || undefined,
    }));
    const commit = (list: string[]) => onSet(list.length === 0 ? null : list.join(", "));
    return (
      <div>
        {heading}
        <SearchPicker
          id={id}
          options={options}
          selected={names.map((n) => canonical(n)?.name ?? n)}
          multi
          loading={!loaded}
          noun={kind}
          onChange={commit}
          onCreate={(text) => setCreating(text)}
        />
        {unknown.map((name) => (
          <div
            key={name}
            role="alert"
            className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-danger bg-danger-subtle px-2.5 py-1.5 text-xs text-danger"
          >
            <span>
              The {kind} "{name}" does not exist. Create it, or remove it before saving.
            </span>
            <span className="flex gap-1.5">
              <Button size="sm" onClick={() => setCreating(name)}>
                Create {kind}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => commit(names.filter((n) => n !== name))}>
                Remove
              </Button>
            </span>
          </div>
        ))}
        {/*
          Portalled out of the project form: a <form> inside a <form> is invalid HTML, and the
          browser would treat the create button as submitting the outer one.
        */}
        {createPortal(
          kind === "squad" ? (
            <SquadFormModal
              key={creating ?? "closed"}
              target={creating !== null ? "new" : null}
              initialName={creating ?? ""}
              onClose={() => setCreating(null)}
              onSaved={(created) => replaceOrAdd(names, creating, created.name, commit)}
            />
          ) : (
            <TribeFormModal
              key={creating ?? "closed"}
              target={creating !== null ? "new" : null}
              initialName={creating ?? ""}
              onClose={() => setCreating(null)}
              onSaved={(created) => replaceOrAdd(names, creating, created.name, commit)}
            />
          ),
          document.body,
        )}
      </div>
    );
  }

  if (def.type === "select" || def.type === "boolean") {
    const options: PickOption[] =
      def.type === "boolean"
        ? [
            { id: "true", name: "Yes" },
            { id: "false", name: "No" },
          ]
        : (def.options ?? []).map((o) => ({ id: o, name: o }));
    const current = def.type === "boolean" ? (raw === true ? "true" : raw === false ? "false" : "") : asString;
    return (
      <div>
        {heading}
        <SearchPicker
          id={id}
          options={options}
          selected={current === "" ? [] : [current]}
          multi={false}
          noun="value"
          onChange={(list) => {
            const v = list[0] ?? null;
            onSet(v === null ? null : def.type === "boolean" ? v === "true" : v);
          }}
        />
      </div>
    );
  }

  return (
    <FormRow label={def.label} htmlFor={id}>
      {def.type === "text" ? (
        <Textarea id={id} value={asString} onChange={(v) => onSet(v === "" ? null : v)} />
      ) : (
        <TextInput
          id={id}
          type={def.type === "number" ? "number" : "text"}
          value={asString}
          onChange={(v) => onSet(v === "" ? null : def.type === "number" ? Number(v) : v)}
        />
      )}
    </FormRow>
  );
}

function replaceOrAdd(names: string[], typed: string | null, created: string, commit: (l: string[]) => void) {
  const t = (typed ?? "").toLowerCase();
  if (names.some((n) => n.toLowerCase() === t)) commit(names.map((n) => (n.toLowerCase() === t ? created : n)));
  else commit([...names, created]);
}

/**
 * A searchable tick list. `multi` allows several; otherwise picking one replaces the other and
 * clicking the chosen one again clears it. Chosen entries sort first so they never need finding.
 */
export function SearchPicker({
  id,
  options,
  selected,
  multi,
  onChange,
  noun,
  loading,
  onCreate,
}: {
  id: string;
  options: PickOption[];
  selected: string[];
  multi: boolean;
  onChange: (next: string[]) => void;
  noun: string;
  loading?: boolean;
  onCreate?: (text: string) => void;
}) {
  const [search, setSearch] = useState("");
  const needle = search.trim().toLowerCase();
  const isOn = (o: PickOption) => selected.some((s) => s.toLowerCase() === o.id.toLowerCase());
  const shown = options
    .filter((o) => needle === "" || o.name.toLowerCase().includes(needle) || (o.meta ?? "").toLowerCase().includes(needle))
    .sort((a, b) => Number(isOn(b)) - Number(isOn(a)) || a.name.localeCompare(b.name));
  const canCreate = onCreate !== undefined && needle !== "" && !options.some((o) => o.name.toLowerCase() === needle);

  function toggle(o: PickOption) {
    if (isOn(o)) onChange(selected.filter((s) => s.toLowerCase() !== o.id.toLowerCase()));
    else onChange(multi ? [...selected, o.id] : [o.id]);
  }

  const createButton = canCreate ? (
    <Button size="sm" onClick={() => onCreate?.(search.trim())}>
      Create "{search.trim()}"
    </Button>
  ) : null;

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-end gap-3">
        <div className="flex-1">
          <TextInput id={id} value={search} onChange={setSearch} placeholder={`Search ${noun}s…`} ariaLabel={`Search ${noun}s`} />
        </div>
        <span className="nums pb-1.5 text-xs text-text-muted">{selected.length} selected</span>
      </div>
      <div className="h-[46vh] max-h-[420px] overflow-y-auto rounded-md border border-border-base">
        {loading ? (
          <p className="p-3 text-xs text-text-faint">Loading…</p>
        ) : shown.length === 0 ? (
          <div className="flex flex-wrap items-center gap-2 p-3 text-xs text-text-muted">
            <span>{needle ? `No match for "${search.trim()}".` : `No ${noun}s exist yet.`}</span>
            {createButton}
          </div>
        ) : (
          <ul>
            {shown.map((o) => (
              <li key={o.id} className="border-b border-border-base last:border-b-0">
                <label className="flex cursor-pointer items-center gap-2.5 px-3 py-2 hover:bg-bg-subtle">
                  <input
                    type="checkbox"
                    checked={isOn(o)}
                    onChange={() => toggle(o)}
                    className={`size-4 shrink-0 accent-accent ${multi ? "" : "rounded-full"}`}
                  />
                  <span className="min-w-0 flex-1 text-sm text-text-base">{o.name}</span>
                  {o.meta ? <span className="shrink-0 text-xs text-text-muted">{o.meta}</span> : null}
                </label>
              </li>
            ))}
            {createButton ? <li className="p-2">{createButton}</li> : null}
          </ul>
        )}
      </div>
    </div>
  );
}
