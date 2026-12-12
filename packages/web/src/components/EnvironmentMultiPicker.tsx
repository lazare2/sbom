import { useEffect, useRef, useState } from "react";

interface PickerEnvironment {
  id: string;
  name: string;
  isProduction: boolean;
}

/**
 * Choosing environments from a drop-down: the button names what is selected, the list under it
 * has one row per environment in stage order.
 *
 * `multiple` (the default): a checkbox per environment and a "Select all". Otherwise one choice:
 * radio buttons, and the list closes on a pick. Both look the same, so pages that take one
 * environment and pages that take several read as the same control.
 *
 * The last selected environment cannot be cleared: a view over no environment shows nothing,
 * and a page that silently fell back to some other environment would be worse.
 */
export function EnvironmentMultiPicker({
  environments,
  selected,
  onChange,
  multiple = true,
}: {
  environments: PickerEnvironment[];
  selected: string[];
  onChange: (ids: string[]) => void;
  multiple?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const all = environments.every((e) => selected.includes(e.id));
  const names = environments
    .filter((e) => selected.includes(e.id))
    .map((e) => e.name);
  const summary =
    multiple && all && environments.length > 1
      ? "All environments"
      : names.join(", ");
  const toggle = (id: string) => {
    if (!multiple) {
      onChange([id]);
      setOpen(false);
      return;
    }
    const next = selected.includes(id)
      ? selected.filter((x) => x !== id)
      : [...selected, id];
    if (next.length > 0)
      onChange(
        environments.filter((e) => next.includes(e.id)).map((e) => e.id),
      );
  };

  return (
    <div ref={rootRef} className="relative inline-block">
      <button
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        aria-label={`Environments: ${summary}`}
        title={summary}
        onClick={() => setOpen((v) => !v)}
        className="inline-flex h-[34px] w-[260px] max-w-full items-center justify-between gap-2 rounded-md border border-border-strong bg-bg-raised px-2.5 text-left text-sm text-text-base focus:border-accent"
      >
        <span className="truncate">{summary}</span>
        <span aria-hidden="true" className="text-[10px] text-text-faint">
          ▼
        </span>
      </button>
      {open ? (
        <div
          role="group"
          aria-label="Environments"
          className="absolute left-0 z-30 mt-1 w-[260px] overflow-hidden rounded-lg border border-border-strong bg-bg-raised py-1 shadow-lg"
        >
          {environments.map((e) => {
            const on = selected.includes(e.id);
            const last = multiple && on && selected.length === 1;
            return (
              <label
                key={e.id}
                title={
                  last ? "At least one environment stays selected." : undefined
                }
                className={`flex items-center gap-2 px-3 py-1.5 text-sm text-text-base ${last ? "cursor-default" : "cursor-pointer hover:bg-bg-subtle"}`}
              >
                <input
                  type={multiple ? "checkbox" : "radio"}
                  name={multiple ? undefined : "environment-picker"}
                  checked={on}
                  disabled={last}
                  onChange={() => toggle(e.id)}
                  className="size-3.5 accent-[var(--accent)] disabled:opacity-50"
                />
                <span className="truncate">{e.name}</span>
                {e.isProduction ? (
                  <span className="ml-auto text-[11px] text-text-faint">
                    production
                  </span>
                ) : null}
              </label>
            );
          })}
          {multiple ? (
            <div className="mt-1 border-t border-border-base px-3 pt-1.5 pb-1">
              <button
                type="button"
                disabled={all}
                onClick={() => onChange(environments.map((e) => e.id))}
                className="text-xs text-accent hover:underline disabled:cursor-default disabled:text-text-faint disabled:no-underline"
              >
                Select all
              </button>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
