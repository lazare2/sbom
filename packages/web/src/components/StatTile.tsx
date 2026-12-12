import { Link } from "react-router";
import { formatNumber } from "../lib/format.ts";

/**
 * One headline figure, optionally a link to the list behind it.
 *
 * A figure you cannot drill into is trivia - "9 stale projects" only becomes work once you
 * can see which nine - so a tile takes `to` wherever such a list exists.
 */
export function StatTile({
  label,
  value,
  hint,
  to,
  tone,
  onClick,
}: {
  label: string;
  value: number | string;
  hint?: string;
  to?: string;
  /** Makes the tile a button, e.g. to open a list in a popup. */
  onClick?: () => void;
  tone?: "warn" | "ok" | "danger";
}) {
  const toneClass =
    tone === "danger" ? "text-danger" : tone === "warn" ? "text-warn" : tone === "ok" ? "text-ok" : "text-text-base";

  const body = (
    <>
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">{label}</p>
      <p className={`nums mt-1 text-2xl font-semibold ${toneClass}`}>
        {typeof value === "number" ? formatNumber(value) : value}
      </p>
      {hint ? <p className="mt-0.5 text-xs text-text-muted">{hint}</p> : null}
    </>
  );

  if (onClick)
    return (
      <button
        type="button"
        onClick={onClick}
        className="block h-full w-full rounded-lg border border-border-base bg-bg-raised px-4 py-3 text-left transition-colors hover:border-border-strong hover:bg-bg-subtle"
      >
        {body}
      </button>
    );
  if (!to) return <div className="h-full rounded-lg border border-border-base bg-bg-raised px-4 py-3">{body}</div>;
  return (
    <Link
      to={to}
      className="block h-full rounded-lg border border-border-base bg-bg-raised px-4 py-3 transition-colors hover:border-border-strong hover:bg-bg-subtle"
    >
      {body}
    </Link>
  );
}

/** A proportion bar beside its percentage, relative to the largest value in the table. */
export function ShareBar({ value, max }: { value: number; max: number }) {
  const pct = max > 0 ? Math.max(1, Math.round((value / max) * 100)) : 0;
  return (
    // data-no-fit: a bar and its figure are one thing, not a row of badges to cut down to "+N".
    <div data-no-fit="" className="flex items-center gap-2">
      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-neutral-subtle">
        <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
      </div>
      <span className="nums w-9 text-right text-xs text-text-muted">{pct}%</span>
    </div>
  );
}
