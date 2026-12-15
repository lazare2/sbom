import type { ReactNode } from "react";
import { Textarea, TextInput } from "./ui.tsx";

/** Name, email and description of a squad or tribe: the Details tab of its Manage window. */
export interface TeamDetails {
  name: string;
  email: string;
  description: string;
}

export function sameDetails(a: TeamDetails, b: TeamDetails): boolean {
  return a.name.trim() === b.name.trim() && a.email.trim() === b.email.trim() && a.description.trim() === b.description.trim();
}

export function TeamDetailsTab({
  kind,
  value,
  onChange,
  nameHint,
  children,
}: {
  kind: "squad" | "tribe";
  value: TeamDetails;
  onChange: (next: TeamDetails) => void;
  nameHint?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto px-5 py-4">
      <section className="rounded-lg border border-border-base bg-bg-subtle/60 p-4">
        <h3 className="mb-3 text-[11px] font-semibold tracking-wide text-text-muted uppercase">Details</h3>
        <div className="grid max-w-xl gap-3">
          <label className="block text-xs text-text-muted">
            Name
            <span className="mt-1 block">
              <TextInput value={value.name} onChange={(name) => onChange({ ...value, name })} ariaLabel="Name" />
            </span>
            {nameHint ? <span className="mt-1 block text-[11px] text-text-faint">{nameHint}</span> : null}
          </label>
          <label className="block text-xs text-text-muted">
            {kind === "squad" ? "Squad email (optional)" : "Tribe email (optional)"}
            <span className="mt-1 block">
              <TextInput value={value.email} onChange={(email) => onChange({ ...value, email })} ariaLabel="Email" placeholder="team@example.com" />
            </span>
          </label>
          <label className="block text-xs text-text-muted">
            Description (optional)
            <span className="mt-1 block">
              <Textarea value={value.description} onChange={(description) => onChange({ ...value, description })} rows={3} />
            </span>
          </label>
        </div>
      </section>
      {children}
    </div>
  );
}

/**
 * A squad's one tribe. A squad that is in several tribes from before keeps them until one is
 * picked here; "keep" stands for that untouched state.
 */
export function TribeChoice({
  tribes,
  current,
  value,
  onChange,
  required,
}: {
  tribes: Array<{ id: string; name: string }>;
  /** The tribes the squad is in now. */
  current: Array<{ id: string; name: string }>;
  /** The choice: a tribe id, null for none, or "keep" for unchanged. */
  value: string | null | "keep";
  onChange: (next: string | null) => void;
  required: boolean;
}) {
  const chosen = value === "keep" ? (current.length === 1 ? current[0]!.id : current.length === 0 ? null : "keep") : value;
  const options: Array<{ id: string | null; name: string }> = [{ id: null, name: "No tribe" }, ...tribes];
  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto px-5 py-4">
      {current.length > 1 && value === "keep" ? (
        <div className="rounded-md border border-warn/40 bg-warn-subtle p-2.5 text-xs text-warn">
          From before, this squad is in {current.length} tribes: {current.map((t) => t.name).join(", ")}. They stay until you pick one
          here and save.
        </div>
      ) : null}
      <p className="text-xs text-text-muted">
        A squad belongs to one tribe. A new squad has none until you set it.
        {required ? " Every squad must belong to a tribe (Squads page setting)." : ""}
      </p>
      <div role="radiogroup" aria-label="Tribe" className="flex max-w-md flex-col gap-1.5">
        {options.map((t) => {
          const disabled = t.id === null && required;
          const on = chosen === t.id;
          return (
            <label
              key={t.id ?? "none"}
              className={`flex items-center gap-2.5 rounded-md border px-3 py-2 text-sm ${
                disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"
              } ${on ? "border-accent bg-accent-subtle" : "border-border-base bg-bg-subtle"}`}
            >
              <input type="radio" name="tribe" checked={on} disabled={disabled} onChange={() => onChange(t.id)} />
              {t.id === null ? <span className="text-text-muted">{t.name}</span> : t.name}
            </label>
          );
        })}
      </div>
    </div>
  );
}
