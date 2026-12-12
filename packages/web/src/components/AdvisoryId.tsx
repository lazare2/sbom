import { useState } from "react";
import { Link } from "react-router";
import { preferCve } from "@sbom/shared";

/**
 * An advisory id, CVE first, with "+N" for its other ids. Clicking "+N" lists them inline;
 * the link always opens the advisory under its own id, which is what the routes know.
 */
export function AdvisoryId({
  id,
  aliases,
  link = true,
  className = "",
}: {
  id: string;
  aliases?: readonly string[];
  link?: boolean;
  className?: string;
}) {
  const { primary, others } = preferCve(id, aliases);
  const [open, setOpen] = useState(false);
  const text = "font-mono text-xs whitespace-nowrap";
  return (
    <span className={`inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5 ${className}`}>
      {link ? (
        <Link to={`/vulnerabilities/${encodeURIComponent(id)}`} className={`${text} text-accent hover:underline`} title={others.join(", ") || undefined}>
          {primary}
        </Link>
      ) : (
        <span className={`${text} text-accent`} title={others.join(", ") || undefined}>{primary}</span>
      )}
      {others.length > 0 ? (
        open ? (
          others.map((o) => (
            <span key={o} className={`${text} text-[11px] text-text-faint`}>
              {o}
            </span>
          ))
        ) : (
          <button
            type="button"
            data-chip-more=""
            onClick={(e) => {
              e.stopPropagation();
              setOpen(true);
            }}
            title={others.join(", ")}
            className="shrink-0 rounded bg-neutral-subtle px-1.5 py-0.5 text-[11px] font-medium text-text-muted hover:text-text-base"
          >
            +{others.length}
          </button>
        )
      ) : null}
      {/* Hidden in the row; a row popup copies the id with this shown, so the other ids sit under it. */}
      {others.length > 0 && !open ? (
        <span hidden className="basis-full font-mono text-[11px] font-normal text-text-faint">
          {others.join(", ")}
        </span>
      ) : null}
    </span>
  );
}
