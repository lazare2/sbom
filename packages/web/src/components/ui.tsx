import { createPortal } from "react-dom";
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import type { ScanSource } from "@sbom/shared";
import { STATUS_LABELS } from "../lib/format.ts";
import { ApiError } from "../lib/api.ts";

/**
 * Shared primitives.
 *
 * Hand-written rather than pulled from a component library: the surface actually
 * needed here is small (badges, tables, pagination, empty and error states), and
 * every one of them is a few lines of Tailwind. A dependency would be more code
 * to keep current than it saves.
 */

// --- badges ----------------------------------------------------------------

export type BadgeTone = "neutral" | "ok" | "warn" | "danger" | "info" | "accent" | "critical" | "high" | "medium" | "low";

const BADGE_TONES: Record<BadgeTone, string> = {
  neutral: "bg-neutral-subtle text-text-muted",
  ok: "bg-ok-subtle text-ok",
  warn: "bg-warn-subtle text-warn",
  danger: "bg-danger-subtle text-danger",
  info: "bg-info-subtle text-info",
  accent: "bg-accent-subtle text-accent",
  // Severities, in the colors of every count and chart.
  critical: "bg-sev-critical/12 text-sev-critical-text",
  high: "bg-sev-high/15 text-sev-high-text",
  medium: "bg-sev-medium/20 text-sev-medium-text",
  low: "bg-sev-low/18 text-sev-low-text",
};

/** JFrog Xray flags the advisory as a malicious package (the Xray malicious check is on). */
export function MaliciousBadge() {
  return (
    <Badge tone="danger" title="JFrog Xray identifies this as a malicious package: treat it as a compromise, not a flaw to patch. See the Malicious Packages page.">
      malicious
    </Badge>
  );
}

export function Badge({
  children,
  tone = "neutral",
  title,
}: {
  children: ReactNode;
  tone?: BadgeTone;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${BADGE_TONES[tone]}`}
    >
      {children}
    </span>
  );
}

/**
 * Project status.
 *
 * `pending_confirmation` renders as "Unconfirmed" in a warning tone. That
 * wording is deliberate: the raw enum value reads like a workflow state, whereas
 * a reader needs to know the data is real but the project record is not yet
 * vouched for.
 */
export function StatusBadge({ status }: { status: string }) {
  const tone: BadgeTone =
    status === "active" ? "ok" : status === "pending_confirmation" ? "warn" : "neutral";
  const title =
    status === "pending_confirmation"
      ? "Auto-created from a scan whose app_name matched no known project. Awaiting admin confirmation."
      : status === "inactive"
        ? "Marked inactive by an administrator. Hidden from the default list view."
        : undefined;
  return (
    <Badge tone={tone} title={title}>
      {STATUS_LABELS[status] ?? status}
    </Badge>
  );
}

/**
 * Marks a scan whose SBOM was uploaded by hand rather than posted by a pipeline.
 *
 * Renders nothing for `ci`. Badging the overwhelming default would be noise on
 * every row of every history table, whereas a hand-uploaded build that looked
 * identical to a pipeline's would misrepresent where the data came from.
 *
 * `info`, not `warn`: a manual upload is a legitimate, fully-processed build that
 * is treated identically everywhere else in the platform, and an amber badge would
 * read as a problem with the data. The tooltip names the uploader, because "who
 * decided this is the current build" is the question the badge exists to answer.
 */
export function ScanSourceBadge({
  source,
  uploadedByEmail,
}: {
  source: ScanSource;
  uploadedByEmail?: string | null;
}) {
  if (source !== "manual") return null;
  return (
    <Badge
      tone="info"
      title={
        uploadedByEmail
          ? `Uploaded manually by ${uploadedByEmail}, not posted by a CI pipeline.`
          : "Uploaded manually, not posted by a CI pipeline."
      }
    >
      manual
    </Badge>
  );
}

export function EcosystemBadge({ ecosystem }: { ecosystem: string }) {
  return (
    <span className="inline-block rounded bg-neutral-subtle px-1.5 py-0.5 font-mono text-[11px] text-text-muted">
      {ecosystem}
    </span>
  );
}

// --- layout blocks ---------------------------------------------------------

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`flex flex-col rounded-lg border border-border-base bg-bg-raised ${className}`}>{children}</div>
  );
}

export function CardHeader({
  title,
  subtitle,
  hint,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  /** An explanation shown on hover over the title, instead of a line of text under it. */
  hint?: string;
  actions?: ReactNode;
}) {
  const fullText = useContext(FullTextContext);
  if (!fullText && subtitle) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-base px-4 py-3">
        <div className="flex min-w-0 flex-1 items-center gap-1.5">
          <h2 className="truncate text-sm font-semibold text-text-base" title={typeof title === "string" ? title : undefined}>
            {title}
          </h2>
          <InfoTip>{subtitle}</InfoTip>
        </div>
        {actions ? (
          <div className="ml-auto flex max-w-full shrink-0 flex-nowrap items-center justify-end gap-2 [&_button]:h-8 [&_button]:px-3 [&_button]:text-xs [&_input:not([type=checkbox])]:h-8 [&_input:not([type=checkbox])]:py-0 [&_input:not([type=checkbox])]:text-xs [&_select]:h-8 [&_select]:py-0 [&_select]:text-xs">
            {actions}
          </div>
        ) : null}
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-base px-4 py-3 sm:flex-nowrap">
      <div className="min-w-0 flex-1">
        <h2 className="text-sm font-semibold text-text-base">
          {hint ? (
            <span title={hint} className="inline-flex cursor-help items-center gap-1.5">
              {title}
              <InfoIcon />
            </span>
          ) : (
            title
          )}
        </h2>
        {subtitle ? <p className="mt-0.5 text-xs text-text-muted">{subtitle}</p> : null}
      </div>
      {/*
        Right-aligned, so the last control - an export, usually - stays at the right edge.
        Every control here gets one height and text size, so a search box, a dropdown and a
        button side by side line up instead of being three different sizes.
      */}
      {actions ? (
        <div className="ml-auto flex max-w-full shrink-0 flex-wrap items-center justify-end gap-2 [&_button]:h-8 [&_button]:px-3 [&_button]:text-xs [&_input:not([type=checkbox])]:h-8 [&_input:not([type=checkbox])]:py-0 [&_input:not([type=checkbox])]:text-xs [&_select]:h-8 [&_select]:py-0 [&_select]:text-xs">
          {actions}
        </div>
      ) : null}
    </div>
  );
}

/** A circled "i" beside a title: hover, focus or click shows what the table is about. */
export function InfoTip({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const [pinned, setPinned] = useState(false);
  const shown = open || pinned;
  return (
    <span className="relative inline-flex shrink-0" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        type="button"
        aria-label="About this table"
        aria-expanded={shown}
        onClick={() => setPinned((p) => !p)}
        onBlur={() => setPinned(false)}
        className="rounded-full p-0.5 hover:bg-bg-subtle focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <InfoIcon />
      </button>
      {shown ? (
        <span
          role="tooltip"
          className="absolute top-full left-0 z-30 mt-1.5 w-max max-w-[340px] rounded-md border border-border-base bg-bg-raised px-3 py-2 text-xs leading-relaxed font-normal text-text-muted shadow-lg"
        >
          {children}
        </span>
      ) : null}
    </span>
  );
}

/** A small circled "i": marks a title that explains itself on hover. */
export function InfoIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" className="h-3.5 w-3.5 shrink-0 text-text-faint" fill="none" stroke="currentColor" strokeWidth="1.5">
      <circle cx="8" cy="8" r="6.5" />
      <path d="M8 7.2v3.8M8 4.9v.2" strokeLinecap="round" />
    </svg>
  );
}

/**
 * True inside Admin, where the highlighted menu entry already says where you are: page headers
 * there keep their one-line description and buttons, and leave the title to the admin layout
 * (one heading for screen readers).
 */
export const PageTitleInMenu = createContext(false);

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  const titleInMenu = useContext(PageTitleInMenu);
  if (titleInMenu && !subtitle && !actions) return null;
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        {titleInMenu ? null : <h1 className="text-xl font-semibold tracking-tight text-text-base">{title}</h1>}
        {subtitle ? <div className={`${titleInMenu ? "" : "mt-1 "}text-sm text-text-muted`}>{subtitle}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/** A labelled value, for detail panels. */
export function Field({
  label,
  children,
  wrap = false,
}: {
  label: string;
  children: ReactNode;
  /** Wraps onto more lines instead of ending in "…": for values that must be read in full. */
  wrap?: boolean;
}) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium uppercase tracking-wide text-text-faint">{label}</dt>
      <dd className={`mt-0.5 text-sm text-text-base ${wrap ? "break-words whitespace-normal" : "truncate"}`}>{children}</dd>
    </div>
  );
}

// --- table -----------------------------------------------------------------

/**
 * Wide tables scroll inside their own container so the page body never scrolls
 * horizontally - a dependency table with long purls is easily 1400px wide.
 */
export function TableWrap({ children }: { children: ReactNode }) {
  return <div className="overflow-x-auto">{children}</div>;
}

/**
 * Widest a column is by default. Text that needs more ends in "…" (full text on hover and in the
 * row popup); dragging the column edge makes it wider. One number for every table, so no single
 * column (a long project name, say) takes the width the other columns need.
 */
export const MAX_COLUMN_PX = 200;

/** When a table does not fit its box, text columns give up width down to this first, then down to `MIN_AUTO_COLUMN_PX`. */
const SQUEEZE_FLOOR_PX = 90;
/** How wide a heading marked `wide` (a name column) may grow to show its longest name. */
export const WIDE_COLUMN_PX = 360;

/** Narrowest a column is made by the automatic layout. Below this the header text is unreadable. */
const MIN_AUTO_COLUMN_PX = 48;

/** A name column (`wide`) in a table that scrolls sideways anyway, as on a phone, keeps this much. */
const SCROLLING_NAME_PX = 120;
/** And its other text columns this much. */
const SCROLLING_TEXT_PX = 88;

/** Narrowest a text column can be dragged to by hand: some of its heading always stays readable. */
const MIN_DRAGGED_TEXT_PX = 60;
/** And a column of numbers, which is also never dragged narrower than its widest number. */
const MIN_DRAGGED_NUMBER_PX = 44;

interface ColumnResize {
  begin: (event: React.PointerEvent, th: HTMLTableCellElement) => void;
  reset: () => void;
}

const ColumnResizeContext = createContext<ColumnResize | null>(null);

/**
 * The header row that names the columns: the last one. Rows above it only group columns
 * ("App", "Runtime image") with colspans, so they say nothing about single column widths.
 */
function columnRow(table: HTMLTableElement): HTMLTableRowElement | undefined {
  const rows = table.tHead?.rows;
  return rows?.[rows.length - 1];
}

/**
 * The columns that are resized together, as lists of column positions: those under one group
 * heading ("App", "Runtime image") are one block, every other column is a block of its own.
 */
function columnBlocks(table: HTMLTableElement): number[][] {
  const count = columnRow(table)?.cells.length ?? 0;
  const single = Array.from({ length: count }, (_, i) => [i]);
  const rows = table.tHead?.rows;
  const groups = rows && rows.length > 1 ? Array.from(rows[rows.length - 2]!.cells) : [];
  if (groups.reduce((sum, c) => sum + c.colSpan, 0) !== count) return single;
  const blocks: number[][] = [];
  let at = 0;
  for (const cell of groups) {
    const columns = single.slice(at, at + cell.colSpan).flat();
    if ((cell.textContent ?? "").trim() !== "") blocks.push(columns);
    else blocks.push(...columns.map((i) => [i]));
    at += cell.colSpan;
  }
  return blocks;
}

/**
 * The key a table's dragged widths are remembered under: its column headings.
 *
 * Derived rather than passed so that every table gets resizing without each call site
 * inventing an id. Two tables that share every heading are the same table as far as a
 * reader's column preferences go - the same list on two different projects, for instance. A
 * table that shows or hides a column gets a separate entry per layout, which is correct: the
 * stored widths are positional. The sort carets are stripped because they change on every click.
 */
function columnKey(table: HTMLTableElement): string | null {
  const row = columnRow(table);
  if (!row) return null;
  const labels = Array.from(row.cells, (cell) => (cell.textContent ?? "").replace(/[↕▲▼]/g, "").trim());
  return `sbom.columns:${labels.join("|")}`;
}

/**
 * Widths set by hand, by column position: null where the column sizes itself. Stored as
 * `{ manual: [...] }`; the plain arrays older versions stored are ignored (those froze every column).
 */
type ManualWidths = Array<number | null>;

function readManual(key: string, columns: number): ManualWidths | null {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    const manual = (parsed as { manual?: unknown } | null)?.manual;
    if (
      Array.isArray(manual) &&
      manual.length === columns &&
      manual.every((w) => w === null || (typeof w === "number" && Number.isFinite(w) && w > 0)) &&
      manual.some((w) => w !== null)
    ) {
      return manual as ManualWidths;
    }
  } catch {
    // Storage blocked or the entry is corrupt: fall back to the default layout.
  }
  return null;
}

function writeManual(key: string, manual: ManualWidths | null) {
  try {
    if (manual && manual.some((w) => w !== null)) {
      window.localStorage.setItem(key, JSON.stringify({ manual: manual.map((w) => (w === null ? null : Math.round(w))) }));
    } else window.localStorage.removeItem(key);
  } catch {
    // A width that is not remembered is a convenience lost, not an error.
  }
}

/** A heading's own `width` in pixels, when it was given one in px or rem. */
function explicitWidth(th: HTMLTableCellElement): number | null {
  const w = th.style.width;
  if (w.endsWith("px")) return parseFloat(w);
  if (w.endsWith("rem")) return parseFloat(w) * (parseFloat(getComputedStyle(document.documentElement).fontSize) || 16);
  return null;
}

interface Layout {
  /** The widths applied, spare room included. */
  widths: number[];
  /** The same before the spare room was added: what each column needs. */
  base: number[];
  /** The column that takes the spare room: the buttons column, else the last one. -1: every column was sized by hand. */
  slack: number;
  /** The widths set by hand, which the layout keeps. */
  manual: ManualWidths;
  /** The narrowest each column can be dragged to. */
  min: number[];
}

/**
 * Works out every column's width from its content.
 *
 * For a moment the table is laid out at its natural size (every cell at full length, nothing
 * cut), each column is measured, and the old layout is put back - all before the browser paints.
 *
 * - A column with no heading holds the row's buttons: it gets its full width, never cut.
 * - A heading given a `width` starts at it (up to the cap), and grows and shrinks like the rest.
 * - Every other column gets what its content needs, up to `MAX_COLUMN_PX`.
 * - Room left over is shared evenly by the content columns: first up to the cap, then past it,
 *   so no one column becomes a wide empty strip.
 * - Room missing comes out of the text columns first, the widest first (see `lowerToFit`): down to
 *   `SQUEEZE_FLOOR_PX`, then to their heading's width, then to `MIN_AUTO_COLUMN_PX`. Columns of
 *   numbers give back only what they hold beyond their numbers. Only then does the table scroll.
 */
function measureLayout(table: HTMLTableElement, saved: ManualWidths | null): Layout | null {
  const row = columnRow(table);
  const container = table.parentElement?.clientWidth ?? 0;
  if (!row || container <= 0) return null;
  const cells = Array.from(row.cells);

  // Natural widths: no fixed layout, no width, rows that span columns hidden (they would spread
  // their own width over the columns), and badges that were hidden for room shown again.
  const restore: Array<() => void> = [];
  const setStyle = (el: HTMLElement, prop: "display" | "width" | "tableLayout" | "minWidth", value: string) => {
    const old = el.style[prop];
    el.style[prop] = value;
    restore.push(() => (el.style[prop] = old));
  };
  table.setAttribute("data-measuring", "");
  setStyle(table, "tableLayout", "auto");
  setStyle(table, "width", "max-content");
  setStyle(table, "minWidth", "0");
  table.querySelectorAll<HTMLElement>(":scope > colgroup > col").forEach((col) => setStyle(col, "width", ""));
  // A row-number column (`fit`) is measured without its set width: it gets what its numbers need.
  cells.forEach((c) => {
    if (c.hasAttribute("data-fit")) setStyle(c, "width", "");
  });
  for (const r of Array.from(table.rows)) {
    if (r !== row && Array.from(r.cells).some((c) => c.colSpan > 1)) setStyle(r, "display", "none");
  }
  table.querySelectorAll<HTMLElement>("tbody [data-chip-more]").forEach((more) => {
    setStyle(more, "display", "none");
    Array.from(more.parentElement?.children ?? []).forEach((k) => k !== more && setStyle(k as HTMLElement, "display", ""));
  });
  const natural = cells.map((c) => Math.ceil(c.getBoundingClientRect().width));
  // What each heading needs to be read whole: its text and sort arrow, plus the cell's padding.
  const heading = cells.map((c) => {
    const range = document.createRange();
    range.selectNodeContents(c);
    const style = getComputedStyle(c);
    return Math.ceil(range.getBoundingClientRect().width + parseFloat(style.paddingLeft) + parseFloat(style.paddingRight));
  });
  /*
    What a column needs for its controls: the full width of a cell that holds nothing but buttons
    or a dropdown (row actions, a role picker). A cell with text beside a button (a name with
    filter chips) needs nothing extra: its text can be cut like any other.
  */
  const controlNeed = cells.map(() => 0);
  for (const r of Array.from(table.tBodies[0]?.rows ?? [])) {
    if (Array.from(r.cells).some((c) => c.colSpan > 1)) continue;
    Array.from(r.cells).forEach((c, i) => {
      if (i >= controlNeed.length) return;
      const controls = Array.from(c.querySelectorAll<HTMLElement>("button, select, input"));
      if (controls.length === 0) return;
      const inside = controls.reduce((sum, el) => sum + (el.textContent ?? "").replace(/\s/g, "").length, 0);
      if ((c.textContent ?? "").replace(/\s/g, "").length > inside) return;
      controlNeed[i] = Math.max(controlNeed[i]!, Math.ceil(c.getBoundingClientRect().width));
    });
  }
  // A column of dates (dd-mm-yyyy, or "never" where there is none): kept whole like numbers.
  const dates = cells.map((_, i) => {
    let seen = false;
    for (const r of Array.from(table.tBodies[0]?.rows ?? [])) {
      const text = (r.cells[i]?.textContent ?? "").trim();
      if (!text || /^(never|-|–)$/i.test(text)) continue;
      if (!/^\d{2}-\d{2}-\d{4}$/.test(text)) return false;
      seen = true;
    }
    return seen;
  });
  // Right-aligned or centred: a column of numbers. A number is never cut while text can give way.
  const numeric = cells.map((c, i) => dates[i]! || c.classList.contains("text-right") || c.classList.contains("text-center"));
  // The widest number of each column of numbers: a number is not cut by dragging either.
  const numberNeed = cells.map(() => 0);
  const plainRows = Array.from(table.tBodies[0]?.rows ?? []).filter((r) => r.cells.length === cells.length);
  numeric.forEach((yes, i) => {
    if (!yes || !plainRows[0]) return;
    const style = getComputedStyle(plainRows[0].cells[i]!);
    const padding = [style.paddingLeft, style.paddingRight, style.borderLeftWidth, style.borderRightWidth]
      .reduce((sum, v) => sum + (parseFloat(v) || 0), 1);
    const range = document.createRange();
    for (const r of plainRows) {
      range.selectNodeContents(r.cells[i]!);
      numberNeed[i] = Math.max(numberNeed[i]!, Math.ceil(range.getBoundingClientRect().width + padding));
    }
  });
  table.removeAttribute("data-measuring");
  restore.reverse().forEach((undo) => undo());

  const buttons = cells.map((c) => (c.textContent ?? "").replace(/[↕▲▼]/g, "").trim() === "");
  const fixed = cells.map(explicitWidth);
  // `fit`: a row-number column, exactly as wide as its widest number and heading, never more.
  const fit = cells.map((c) => c.hasAttribute("data-fit"));
  // `wide`: a name column that may grow past the usual cap to show its longest name.
  const capOf = (i: number) => (cells[i]!.hasAttribute("data-wide") ? WIDE_COLUMN_PX : MAX_COLUMN_PX);
  const base = cells.map((_, i) =>
    fit[i]
      ? natural[i]!
      : Math.max(
          MIN_AUTO_COLUMN_PX,
          controlNeed[i]!,
          buttons[i] && fixed[i] === null
            ? natural[i]!
            : numeric[i]
              ? Math.min(Math.max(fixed[i] ?? 0, natural[i]!), capOf(i))
              : Math.min(fixed[i] ?? natural[i]!, capOf(i)),
        ),
  );
  const min = cells.map((_, i) =>
    fit[i] || (buttons[i] && fixed[i] === null)
      ? base[i]!
      : Math.max(
          controlNeed[i]!,
          numeric[i] ? Math.max(MIN_DRAGGED_NUMBER_PX, Math.min(numberNeed[i]!, capOf(i))) : MIN_DRAGGED_TEXT_PX,
        ),
  );
  // Widths saved before there was a minimum may be narrower than it.
  const manual = saved?.map((w, i) => (w === null ? null : Math.max(w, min[i]!))) ?? null;
  // A column sized by hand keeps that width whatever happens; the others lay out around it.
  const pinned = cells.map((_, i) => manual?.[i] != null);
  const widths = base.map((w, i) => manual?.[i] ?? w);

  const lastButtons = buttons.lastIndexOf(true);
  const free = (i: number) => !pinned[i] && !fit[i];
  const slack = free(lastButtons) && lastButtons >= 0 ? lastButtons : Math.max(-1, ...cells.map((_, i) => (free(i) ? i : -1)));
  const total = widths.reduce((sum, w) => sum + w, 0);
  if (total < container) {
    // Spare room is shared evenly by the content columns, none past the cap; the rest goes to the slack column.
    let spare = container - total;
    for (let open = widths.filter((w, i) => free(i) && !buttons[i] && w < capOf(i)).length; spare > 1 && open > 0; ) {
      const share = spare / open;
      open = 0;
      widths.forEach((w, i) => {
        if (!free(i) || buttons[i] || w >= capOf(i)) return;
        const add = Math.min(share, capOf(i) - w);
        widths[i] = w + add;
        spare -= add;
        if (widths[i]! < capOf(i)) open++;
      });
    }
    /*
      Room still left once every column is at the cap is shared evenly by the content columns, so
      no single column (the last one, or the buttons column) becomes one wide empty strip. The
      buttons column keeps the width its buttons need.
    */
    const content = widths.map((_, i) => free(i) && !buttons[i]);
    if (spare > 1 && content.some(Boolean)) {
      const count = content.filter(Boolean).length;
      widths.forEach((w, i) => (widths[i] = content[i] ? w + spare / count : w));
    }
    widths.forEach((w, i) => (widths[i] = Math.floor(w)));
    // Every column sized by hand: the table is as wide as they add up to, narrower than its box.
    if (slack >= 0) widths[slack]! += container - widths.reduce((sum, w) => sum + w, 0);
  } else if (total > container) {
    /*
      Text columns give way first, the widest first, down to a readable width and then further;
      a name column (`wide`) keeps half as much again as the others. Columns of numbers give way
      only after that. Buttons never do. Only then does the table scroll.
    */
    const over = () => widths.reduce((sum, w) => sum + w, 0) - container;
    const text = cells.map((_, i) => i).filter((i) => free(i) && !buttons[i] && !numeric[i]);
    const numbers = cells.map((_, i) => i).filter((i) => free(i) && !buttons[i] && numeric[i]);
    const weight = (i: number) => (cells[i]!.hasAttribute("data-wide") ? 1.5 : 1);
    // Down to a readable width, then to the heading's own width, and only then further.
    const readable = (i: number) => Math.min(SQUEEZE_FLOOR_PX, heading[i]!);
    lowerToFit(widths, text, weight, (i) => Math.max(SQUEEZE_FLOOR_PX * weight(i), controlNeed[i]!), over());
    lowerToFit(widths, text, weight, (i) => Math.max(readable(i), MIN_AUTO_COLUMN_PX, controlNeed[i]!), over());
    // Numbers give back only the room they were given beyond what they need: a cut number misleads.
    lowerToFit(widths, numbers, () => 1, (i) => Math.max(natural[i]!, MIN_AUTO_COLUMN_PX, controlNeed[i]!), over());
    // Still too wide: text down to the narrowest readable column; past that the table scrolls.
    lowerToFit(widths, text, weight, (i) => Math.max(MIN_AUTO_COLUMN_PX, controlNeed[i]!), over());
    // It scrolls anyway: squeezing the text gained nothing, so it stays readable, names the most.
    if (over() > 1) for (const i of text) widths[i] = Math.max(widths[i]!, Math.min(base[i]!, weight(i) > 1 ? SCROLLING_NAME_PX : SCROLLING_TEXT_PX));
    // Rounding down can leave the table a few pixels short of its box.
    const short = container - widths.reduce((sum, w) => sum + w, 0);
    if (short > 0 && slack >= 0) widths[slack]! += short;
  }
  return { widths, base, slack, manual: manual ?? cells.map(() => null), min };
}

/**
 * Takes `over` pixels out of the `columns`, the widest first: every column is lowered to one
 * level (times its weight) and none below its floor. Columns already under the level keep their width.
 */
function lowerToFit(
  widths: number[],
  columns: number[],
  weight: (i: number) => number,
  floor: (i: number) => number,
  over: number,
) {
  if (over <= 0 || columns.length === 0) return;
  const at = (level: number) => columns.map((i) => Math.min(widths[i]!, Math.max(floor(i), level * weight(i))));
  const removed = (level: number) => at(level).reduce((sum, w, k) => sum + widths[columns[k]!]! - w, 0);
  let lo = 0;
  if (removed(0) > over) {
    let hi = Math.max(...columns.map((i) => widths[i]! / weight(i)));
    for (let n = 0; n < 30; n++) {
      const mid = (lo + hi) / 2;
      if (removed(mid) >= over) lo = mid;
      else hi = mid;
    }
  }
  at(lo).forEach((w, k) => (widths[columns[k]!] = Math.floor(w)));
}

/**
 * The rows' text, which tells the table its rows changed. Leaves out the "+N" badge counters:
 * those are written by the table itself after layout and would otherwise trigger a new layout.
 */
function rowsText(table: HTMLTableElement): string {
  const body = table.tBodies[0];
  if (!body) return "";
  const parts: string[] = [String(body.rows.length)];
  const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.parentElement?.closest("[data-chip-more]")) parts.push(node.nodeValue ?? "");
  }
  return parts.join("\u0001");
}

/**
 * The widths after the right edge of block `at` is dragged by `delta` pixels, and the blocks that
 * changed. A wider block shares the room between its columns by their width. A narrower one takes
 * it from all of them, down to each column's minimum; what is still missing then comes out of the
 * block before it, and so on, so no column ever disappears.
 */
export function dragBlock(start: readonly number[], min: readonly number[], blocks: readonly number[][], at: number, delta: number) {
  const widths = start.slice();
  if (delta >= 0) {
    const total = blocks[at]!.reduce((sum, i) => sum + start[i]!, 0);
    for (const i of blocks[at]!) widths[i] = start[i]! * (1 + delta / total);
    return { widths, first: at };
  }
  let missing = -delta;
  let first = at;
  for (let b = at; b >= 0 && missing > 0; b--) {
    const roomOf = (i: number) => Math.max(0, start[i]! - min[i]!);
    const room = blocks[b]!.reduce((sum, i) => sum + roomOf(i), 0);
    if (room <= 0) continue;
    const part = Math.min(1, missing / room);
    for (const i of blocks[b]!) widths[i] = start[i]! - roomOf(i) * part;
    missing -= room * part;
    first = b;
  }
  return { widths, first };
}

/**
 * Makes `widths` fill the box after columns `from`..`to` changed: width over the box comes out of
 * the columns holding more than they need (`base`), in proportion, and width short of it goes to
 * the slack column. The changed columns and the columns sized by hand before are left alone. Only
 * when no column has room to give does the table get wider than the box and scroll; without a slack
 * column it stays narrower.
 */
function fitToBox(widths: number[], base: number[], from: number, to: number, manual: ManualWidths, container: number, slack: number) {
  let total = widths.reduce((sum, w) => sum + w, 0);
  // Columns right of the dragged edge give first, so it stays under the pointer.
  // Columns sized by hand earlier keep their widths.
  const sides = [(i: number) => i > to, (i: number) => i < from];
  for (const side of sides) {
    if (total <= container) break;
    const room = widths.map((w, i) => (manual[i] == null && side(i) ? Math.max(0, w - (base[i] ?? w)) : 0));
    const available = room.reduce((sum, r) => sum + r, 0);
    const share = available > 0 ? Math.min(1, (total - container) / available) : 0;
    widths.forEach((w, i) => (widths[i] = side(i) ? Math.floor(w - room[i]! * share) : w));
    total = widths.reduce((sum, w) => sum + w, 0);
  }
  if (total < container && slack >= 0) widths[slack]! += container - total;
}

/**
 * A table whose columns size themselves to their content (see `measureLayout`) and can be
 * resized by dragging the edge of any heading.
 *
 * Dragging moves that column's edge with the pointer. The columns under one group heading ("App",
 * "Runtime image") are resized together, by the edge of the last one or of the heading. Wider takes
 * its room from the columns that have more than they need; narrower gives it to a column on the
 * right, or leaves the table narrower than its box when there is none. A column stops at its
 * minimum, and dragging on shrinks the one before it (see `dragBlock`). The widths are remembered
 * per browser (see `columnKey`) and kept after a reload while the other columns size themselves
 * around them. Double-clicking any handle returns the table to its default layout.
 */
export function Table({
  children,
  rowPopup = true,
}: {
  children: ReactNode;
  /** False: a click on a row opens nothing (a table whose rows hold nothing more than the row shows). */
  rowPopup?: boolean;
}) {
  const ref = useRef<HTMLTableElement>(null);
  const fullText = useContext(FullTextContext);
  const opensRows = rowPopup && !fullText;
  const [layout, setLayout] = useState<(Layout & { key: string }) | null>(null);
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  /** What the current layout was measured for; a new measurement only when it changes. */
  const measuredFor = useRef("");
  const dragging = useRef(false);
  const [, setResized] = useState(0);

  /*
    Runs after every render, but measures only when something that decides the widths changed:
    the columns, the box width, or the rows. A table inside <FullTextTables> (the printed report)
    keeps the browser's layout until somebody drags.
  */
  useLayoutEffect(() => {
    const table = ref.current;
    if (!table || dragging.current) return;
    const key = columnKey(table);
    if (!key) return;
    const columns = columnRow(table)?.cells.length ?? 0;
    const saved = readManual(key, columns);
    if (fullText && !saved) {
      if (layoutRef.current) setLayout(null);
      measuredFor.current = "";
      return;
    }
    const signature = `${key}\u0000${table.parentElement?.clientWidth ?? 0}\u0000${JSON.stringify(saved)}\u0000${rowsText(table)}`;
    if (signature === measuredFor.current) return;
    measuredFor.current = signature;
    const next = measureLayout(table, saved);
    const old = layoutRef.current;
    // Same widths: no new state, so no render, so no loop with the "+N" badge counting below.
    if (next && old && old.key === key && old.widths.join() === next.widths.join() && old.slack === next.slack) return;
    setLayout(next ? { ...next, key } : null);
  });

  // A wider or narrower box (window resized, side menu folded) needs a new layout.
  useEffect(() => {
    const box = ref.current?.parentElement;
    if (!box) return;
    let width = box.clientWidth;
    const ro = new ResizeObserver(() => {
      if (box.clientWidth === width) return;
      width = box.clientWidth;
      setResized((n) => n + 1);
    });
    ro.observe(box);
    return () => ro.disconnect();
  }, []);


  const resize = useMemo<ColumnResize>(
    () => ({
      begin(event, th) {
        const table = ref.current;
        const key = table ? columnKey(table) : null;
        const row = table ? columnRow(table) : undefined;
        if (!table || !key || !row) return;
        event.preventDefault();
        event.stopPropagation();

        const start = Array.from(row.cells, (cell) => cell.getBoundingClientRect().width);
        // A group heading's edge is the edge of its last column.
        let index = th.cellIndex;
        if (th.parentElement !== row) {
          const before = Array.from((th.parentElement as HTMLTableRowElement).cells).slice(0, th.cellIndex + 1);
          index = before.reduce((sum, c) => sum + c.colSpan, 0) - 1;
        }
        const blocks = columnBlocks(table);
        const at = blocks.findIndex((b) => b.includes(index));
        if (at < 0) return;
        const to = blocks[at]!.at(-1)!;
        const originX = event.clientX;
        const container = table.parentElement?.clientWidth ?? 0;
        const current = layoutRef.current;
        const ours = current?.key === key;
        const base = ours ? current.base : start;
        const min = (ours ? current : measureLayout(table, null))?.min ?? start.map(() => MIN_DRAGGED_TEXT_PX);
        const manual: ManualWidths = ours ? current.manual.slice() : start.map(() => null);
        // Only a column to the right may take the room given up, or the dragged edge would not move.
        const canTake = (i: number) => i > to && manual[i] == null;
        const slack = ours && canTake(current.slack) ? current.slack : start.reduce((last, _, i) => (canTake(i) ? i : last), -1);
        let widths = start;
        let from = blocks[at]![0]!;
        dragging.current = true;

        const move = (e: PointerEvent) => {
          const dragged = dragBlock(start, min, blocks, at, e.clientX - originX);
          widths = dragged.widths.map(Math.round);
          from = blocks[dragged.first]![0]!;
          fitToBox(widths, base, from, to, manual, container, slack);
          setLayout({ key, widths, base, slack, manual, min });
        };
        const end = () => {
          window.removeEventListener("pointermove", move);
          window.removeEventListener("pointerup", end);
          window.removeEventListener("pointercancel", end);
          document.body.style.removeProperty("cursor");
          document.body.style.removeProperty("user-select");
          dragging.current = false;
          if (widths === start) return;
          // Narrower than its box: every width is kept, or the others would spread into the gap.
          const narrower = slack < 0 && widths.reduce((sum, w) => sum + w, 0) < container - 1;
          widths.forEach((w, i) => {
            if (narrower || (i >= from && i <= to)) manual[i] = w;
          });
          writeManual(key, manual);
          measuredFor.current = "";
          setResized((n) => n + 1);
        };
        document.body.style.cursor = "col-resize";
        document.body.style.userSelect = "none";
        window.addEventListener("pointermove", move);
        window.addEventListener("pointerup", end);
        window.addEventListener("pointercancel", end);
      },
      reset() {
        const table = ref.current;
        const key = table ? columnKey(table) : null;
        if (!key) return;
        writeManual(key, null);
        measuredFor.current = "";
        setResized((n) => n + 1);
      },
    }),
    [],
  );

  const widths = layout?.widths ?? null;

  // Rows of badges ([data-chips]) show only the badges that fit whole, then "+N".
  useLayoutEffect(() => {
    const table = ref.current;
    if (!table || fullText) return;
    const run = () => table.querySelectorAll<HTMLElement>("tbody [data-chips], tbody td > :is(.flex,.inline-flex):not([data-no-fit]):not(:has(button,input,select,a[data-row-keep]))").forEach(fitChips);
    run();
    const ro = new ResizeObserver(run);
    ro.observe(table);
    return () => ro.disconnect();
  });
  // Columns inside a block have no edge of their own to drag: only the block's last one has.
  useLayoutEffect(() => {
    const table = ref.current;
    const row = table ? columnRow(table) : undefined;
    if (!table || !row) return;
    const ends = new Set(columnBlocks(table).map((b) => b.at(-1)));
    Array.from(row.cells).forEach((c, i) => c.toggleAttribute("data-inside-block", !ends.has(i)));
  });
  const [details, setDetails] = useState<RowDetails | null>(null);
  return (
    <ColumnResizeContext.Provider value={resize}>
      <table
        ref={ref}
        data-resized={widths ? "" : undefined}
        onClick={
          opensRows
            ? (e) => {
                const next = readRowDetails(e);
                if (next) setDetails(next);
              }
            : undefined
        }
        className={`border-collapse text-sm ${widths ? "" : "w-full"} ${opensRows ? "[&_tbody_tr]:cursor-pointer" : ""}`}
        style={widths ? { tableLayout: "fixed", width: `${widths.reduce((sum, w) => sum + w, 0)}px` } : undefined}
      >
        {widths ? (
          <colgroup>
            {widths.map((w, i) => (
              <col key={i} style={{ width: `${w}px` }} />
            ))}
          </colgroup>
        ) : null}
        {children}
      </table>
      {details ? <RowDetailsDialog details={details} onClose={() => setDetails(null)} /> : null}
    </ColumnResizeContext.Provider>
  );
}

/** Hides the badges of a [data-chips] row that do not fit whole in its cell and adds "+N". */
function fitChips(box: HTMLElement) {
  const cell = box.closest("td");
  if (!cell) return;
  box.querySelector(":scope > [data-chip-more]")?.remove();
  const kids = [...box.children] as HTMLElement[];
  kids.forEach((k) => (k.style.display = ""));
  const style = getComputedStyle(cell);
  const right = cell.getBoundingClientRect().right - parseFloat(style.paddingRight);
  if (kids.every((k) => k.getBoundingClientRect().right <= right + 0.5)) return;
  const more = document.createElement("span");
  more.dataset.chipMore = "";
  more.className = "shrink-0 rounded bg-neutral-subtle px-1.5 py-0.5 text-[11px] font-medium text-text-muted";
  more.textContent = `+${kids.length}`;
  box.append(more);
  const gap = parseFloat(getComputedStyle(box).columnGap) || 4;
  const room = right - more.getBoundingClientRect().width - gap - 1;
  let shown = 0;
  for (const k of kids) {
    if (k.getBoundingClientRect().right > room) break;
    shown++;
  }
  shown = Math.max(shown, 1); // always one, cut if it must be
  const hidden = kids.slice(shown);
  hidden.forEach((k) => (k.style.display = "none"));
  more.textContent = `+${hidden.length}`;
  more.title = hidden.map((k) => (k.textContent ?? "").replace(/\s+/g, " ").trim()).join(", ");
}

/*
  Tables keep every row one line high and cut what does not fit. Clicking a row opens it in a
  popup with every column at full length, so nothing is lost; links and buttons in the row keep
  doing what they did. A table inside <FullTextTables> (the Analytics report, which must show
  exactly what the printed report holds) wraps instead and opens nothing.
*/
const FullTextContext = createContext(false);
export function FullTextTables({ children }: { children: ReactNode }) {
  return <FullTextContext.Provider value={true}>{children}</FullTextContext.Provider>;
}

/*
  The row popup shows that row and nothing else: the table's own columns, in its order, under its
  own column names, with nothing cut. One value goes in a tile; several values (badges, a comma
  list) become a list, one per line; long text shows in full. Whatever is clickable in the row
  stays clickable: a click in the popup is passed to the same element in the table.
*/
type Linked = Map<Element, Element>;
/** Where a cell goes in a two-column popup; "skip" leaves it out of the popup altogether. */
export type DetailSide = "left" | "right" | "skip";
type DetailPart = { side?: "left" | "right" } & (
  | { kind: "tile"; label: string; node: HTMLElement | null }
  | { kind: "list"; label: string; nodes: HTMLElement[]; wrap?: boolean }
  | { kind: "text"; label: string; node: HTMLElement }
);

interface RowDetails {
  kind: string;
  title: HTMLElement;
  badges: HTMLElement[];
  parts: DetailPart[];
  /** Each side stacks on its own, never in left-right pairs: a long list on one side must not push the other down. */
  columns?: boolean;
  open: HTMLElement | null;
  actions: HTMLElement[];
  linked: Linked;
}

const STATUS_HEADER = /^(status|severity|state)$/i;
/** Prose columns: always the full width, so a short one and a long one lay out the same. */
const PROSE_HEADER = /^(description|summary)$/i;
/** A row-number column ("#"): never the popup's title, and not repeated inside it. */
const ROW_NUMBER_HEADER = /^(#|no\.?|rank)$/i;

/** A copy of `src`, each copied element mapped back to its original so clicks can be forwarded. */
function copyLinked(src: Element, linked: Linked): HTMLElement {
  const copy = src.cloneNode(true) as HTMLElement;
  const from = [src, ...src.querySelectorAll("*")];
  const to = [copy, ...copy.querySelectorAll("*")];
  from.forEach((el, i) => to[i] && linked.set(to[i]!, el));
  for (const el of to as HTMLElement[]) {
    el.removeAttribute("id");
    el.removeAttribute("hidden");
    if (el.style?.display === "none") el.style.display = "";
    el.style?.removeProperty("height");
  }
  copy.querySelectorAll("[data-chip-more],[data-detail-hide]").forEach((n) => n.remove());
  // A popup tile carried inside a cell is shown as its own tile, not inside the cell's copy.
  copy.querySelectorAll("[data-detail-part]").forEach((n) => n.remove());
  return copy;
}

/** Wraps copied nodes in a plain span (a cell's children without the cell itself). */
function contents(nodes: Node[]): HTMLElement {
  const box = document.createElement("span");
  box.append(...nodes);
  return box;
}

function readRowDetails(e: React.MouseEvent<HTMLTableElement>): RowDetails | null {
  const target = e.target as HTMLElement;
  if (target.closest("a,button,input,select,textarea,label,summary,[role=button],[role=checkbox],[data-no-row-open]")) return null;
  if ((window.getSelection()?.toString() ?? "").trim()) return null; // selecting text, not opening
  const tr = target.closest("tr");
  if (!tr || tr.parentElement?.tagName !== "TBODY" || tr.hasAttribute("data-row-action") || tr.onclick) return null;
  const table = e.currentTarget;
  if (tr.closest("table") !== table) return null; // a table inside this one's row: its own click
  // The last header row names the columns; rows above it group them ("App", "Runtime image").
  const headRows = table.tHead?.rows;
  const heads = [...(headRows?.[headRows.length - 1]?.cells ?? [])].map((th) => (th.textContent ?? "").replace(/[▲▼↕]/g, "").trim());
  const linked: Linked = new Map();
  // The title is the first column that is not a status (Vulnerabilities starts with Severity)
  // nor a row number (ranked report tables start with "#").
  const titleAt = Math.max(0, heads.findIndex((h, i) => !STATUS_HEADER.test(h) && !ROW_NUMBER_HEADER.test(h) && !!(tr.cells[i]?.textContent ?? "").trim()));
  const d: RowDetails = { kind: heads[titleAt] || "Details", title: document.createElement("span"), badges: [], parts: [], open: null, actions: [], linked };

  if (tr.querySelector("[data-detail-columns]")) d.columns = true;
  const later: DetailPart[] = []; // extras the table hides (Projects groups) go after its columns
  [...tr.cells].forEach((td, i) => {
    const label = td.dataset.detailLabel ?? heads[i] ?? "";
    // Extra popup tiles a cell carries for its row ("Vulnerabilities" on Inventory tables).
    for (const part of td.querySelectorAll<HTMLElement>("[data-detail-part]")) {
      const s = part.dataset.detailPart;
      later.push({ side: s === "right" ? "right" : "left", kind: "tile", label: part.dataset.detailLabel ?? "", node: copyLinked(part, linked) });
    }
    const text = (td.innerText || td.textContent || "").replace(/\s+/g, " ").trim();
    const extras = [...td.querySelectorAll<HTMLElement>("[data-detail-only]")];
    if (i !== titleAt && ROW_NUMBER_HEADER.test(label)) return;
    const sideAttr = td.dataset.detailSide as DetailSide | undefined;
    if (sideAttr === "skip") return;
    const side = sideAttr === "left" || sideAttr === "right" ? sideAttr : undefined;

    // A count whose names travel with the row (Apps: 3) shows the names, one per line.
    const named = i === titleAt ? null : td.querySelector<HTMLElement>("[data-detail-list]");
    if (named) {
      // data-detail-list="wrap": a long list flows in columns instead of one entry per line.
      const wrap = named.dataset.detailList === "wrap";
      d.parts.push({ side, kind: "list", label, wrap, nodes: [...named.children].map((c) => copyLinked(c, linked)) });
      return;
    }
    // A cell placed by its table keeps its own layout, hidden detail-only parts included.
    if (side) {
      const copy = contents([...copyLinked(td, linked).childNodes]);
      const prose = PROSE_HEADER.test(label);
      d.parts.push(prose ? { side, kind: "text", label, node: copy } : { side, kind: "tile", label, node: copy });
      return;
    }

    if (i === titleAt) {
      const copy = copyLinked(td, linked);
      copy.querySelectorAll("[data-detail-only]").forEach((n) => n.remove());
      // A line the popup shows under the name, hidden in the table (squad · tribe).
      copy.querySelectorAll<HTMLElement>("[data-detail-subtitle]").forEach((n) => {
        n.removeAttribute("hidden");
        n.className = "mt-1 block text-xs font-normal text-text-muted";
      });
      d.title = contents([...copy.childNodes]);
      d.open = d.title.querySelector("a");
      for (const x of extras) {
        const items = [...x.children].filter((c) => !c.hasAttribute("data-detail-label")).map((c) => copyLinked(c, linked));
        later.push({ kind: "list", label: x.dataset.detailLabel ?? "More", nodes: items });
      }
      return;
    }
    if (!label && td.querySelector("button,a")) {
      // An unnamed column of row actions (Edit, Roles, …): offered in the footer.
      td.querySelectorAll("button,a").forEach((b) => d.actions.push(copyLinked(b, linked)));
      return;
    }
    if (STATUS_HEADER.test(label)) {
      const copy = copyLinked(td, linked);
      d.badges.push(...([...copy.querySelectorAll<HTMLElement>(":scope > *")].flatMap((n) => (n.children.length > 1 && /flex/.test(n.className) ? [...n.children] : [n])) as HTMLElement[]));
      return;
    }
    const group = td.querySelector<HTMLElement>("[data-chips]") ?? td.querySelector<HTMLElement>(":scope > :is(.flex,.inline-flex)");
    const groupKids = group ? [...group.children].filter((c) => !c.hasAttribute("data-chip-more")) : [];
    if (groupKids.length > 1) {
      d.parts.push({ kind: "list", label, nodes: groupKids.map((c) => copyLinked(c, linked)) });
      return;
    }
    // "1.2.3, 1.2.4, 1.3.0": a comma list of short values becomes one value per line.
    const comma = [...td.querySelectorAll<HTMLElement>("*")].reverse().find((el) => el.children.length === 0 && /^[^\s,]+(, [^\s,]+)+(, …)?$/.test((el.textContent ?? "").trim()));
    if (comma) {
      const values = (comma.textContent ?? "").split(",").map((v) => v.trim()).filter(Boolean);
      const mono = /mono/.test(comma.className) || !!comma.closest(".font-mono");
      d.parts.push({
        kind: "list",
        label,
        nodes: values.map((v) => {
          const s = document.createElement("span");
          s.textContent = v;
          if (mono) s.className = "font-mono text-xs";
          return s;
        }),
      });
      return;
    }
    if (!text && !td.querySelector("svg,img")) {
      d.parts.push({ kind: "tile", label, node: null });
      return;
    }
    const copy = contents([...copyLinked(td, linked).childNodes]);
    d.parts.push(text.length > 70 || PROSE_HEADER.test(label) ? { kind: "text", label, node: copy } : { kind: "tile", label, node: copy });
  });
  d.parts.push(...later);
  return d;
}

/** Puts copied nodes into the page and forwards clicks on them to the originals in the table. */
function Copied({ nodes, linked, onDone, className = "" }: { nodes: Array<HTMLElement | null>; linked: Linked; onDone: () => void; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    ref.current?.replaceChildren(...nodes.filter((n): n is HTMLElement => !!n));
  }, [nodes]);
  return (
    <span
      ref={ref}
      className={`${className} [overflow-wrap:anywhere] [&_*]:!whitespace-normal [&_*]:!overflow-visible [&_*]:!max-w-none [&_.truncate]:!overflow-visible [&_.line-clamp-2]:![-webkit-line-clamp:unset]`}
      onClick={(e) => {
        const hit = (e.target as HTMLElement).closest("a,button,[role=button]");
        const original = hit ? linked.get(hit) : undefined;
        if (!original) return;
        e.preventDefault();
        e.stopPropagation();
        onDone();
        (original as HTMLElement).click();
      }}
    />
  );
}

function RowDetailsDialog({ details: d, onClose }: { details: RowDetails; onClose: () => void }) {
  // Header: the row's first column itself (still a link), with the row's status badges under it.
  // Body: every other column on one line, name left and value right, two columns side by side;
  // long text and long lists take the full width.
  const wide = (p: DetailPart) => p.kind === "text" || (p.kind === "list" && p.nodes.length > 4);
  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={
        <span className="block">
          <span className="block text-lg font-semibold [overflow-wrap:anywhere] [&_a]:font-semibold">
            <Copied nodes={[d.title]} linked={d.linked} onDone={onClose} />
          </span>
          {d.badges.length > 0 ? (
            <Copied nodes={d.badges} linked={d.linked} onDone={onClose} className="mt-1.5 flex flex-wrap gap-1.5 text-xs font-normal" />
          ) : null}
        </span>
      }
      footer={
        <>
          {d.actions.length > 0 ? <Copied nodes={d.actions} linked={d.linked} onDone={onClose} className="mr-auto flex flex-wrap gap-2" /> : null}
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      {d.parts.some((p) => p.side) ? (
        <SidedDetails details={d} onClose={onClose} />
      ) : (
      /* Each field is its own tile, so neighbouring values never run together. */
      <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {d.parts.map((p, i) => (
          <div
            key={i}
            className={`grid min-w-0 grid-cols-[130px_minmax(0,1fr)] items-baseline gap-3 rounded-lg border border-border-base bg-bg-subtle/60 px-3.5 py-2.5 shadow-[0_1px_0_rgb(0_0_0/0.03)] ${wide(p) ? "sm:col-span-2" : ""}`}
          >
            <dt className="text-[11px] font-semibold tracking-wide text-text-muted uppercase">{keepCase(p.label)}</dt>
            <dd className="min-w-0 text-sm font-medium text-text-base">
              {p.kind === "list" ? (
                <span className="flex flex-col items-start gap-1.5">
                  {p.nodes.map((n, j) => (
                    <Copied key={j} nodes={[n]} linked={d.linked} onDone={onClose} />
                  ))}
                </span>
              ) : p.kind === "text" ? (
                <Copied nodes={[p.node]} linked={d.linked} onDone={onClose} className="block font-normal" />
              ) : p.node ? (
                <Copied nodes={[p.node]} linked={d.linked} onDone={onClose} />
              ) : (
                <span className="font-normal text-text-faint">Not set</span>
              )}
            </dd>
          </div>
        ))}
      </dl>
      )}
    </Modal>
  );
}

/**
 * The popup for a table that places its own cells: a wide left column (prose and lists) and a
 * narrower right one (short facts), each field a tile with its name above its value. The
 * layout is the same whatever the content, so a long description never reshuffles the rest.
 */
/** A popup label is shown in capitals; "PKGs" keeps its own case there, as in the headings. */
function keepCase(label: string): ReactNode {
  const parts = label.split(/\b(PKGs)\b/);
  return parts.length === 1 ? label : parts.map((x, i) => (i % 2 ? <span key={i} className="normal-case">{x}</span> : x));
}

function SidedDetails({ details: d, onClose }: { details: RowDetails; onClose: () => void }) {
  const left = d.parts.filter((p) => (p.side ?? "left") === "left");
  const right = d.parts.filter((p) => p.side === "right");
  /*
    With as many tiles on each side, they go in pairs, left beside right, so the two in a row
    share one height. Otherwise each side is its own column, so a long list on one side does
    not stretch a short tile on the other.
  */
  const paired = !d.columns && left.length === right.length;
  const rows = Math.max(left.length, right.length);
  const place = (side: DetailPart[], col: number, i: number): CSSProperties =>
    ({
      "--c": String(col),
      "--r": i === side.length - 1 ? `${i + 1} / ${rows + 1}` : String(i + 1),
    }) as CSSProperties;
  const tile = (p: DetailPart, style: CSSProperties, key: string) => (
      <div key={key} style={style} className="min-w-0 rounded-lg sm:[grid-column:var(--c)] sm:[grid-row:var(--r)] border border-border-base bg-bg-subtle/60 px-3.5 py-2.5 shadow-[0_1px_0_rgb(0_0_0/0.03)]">
        <dt className="mb-1.5 text-[11px] font-semibold tracking-wide text-text-muted uppercase">{keepCase(p.label)}</dt>
        <dd className="min-w-0 text-sm font-medium text-text-base">
          {p.kind === "list" ? (
            p.nodes.length === 0 ? (
              <span className="font-normal text-text-faint">None</span>
            ) : (
              <span
                className={
                  p.wrap
                    ? "grid grid-cols-[repeat(auto-fill,minmax(190px,1fr))] items-center gap-x-4 gap-y-1.5"
                    : "flex flex-col items-start gap-1.5"
                }
              >
                {p.nodes.map((n, j) => (
                  <Copied key={j} nodes={[n]} linked={d.linked} onDone={onClose} />
                ))}
              </span>
            )
          ) : p.node ? (
            <Copied nodes={[p.node]} linked={d.linked} onDone={onClose} className={p.kind === "text" ? "block font-normal" : "block"} />
          ) : (
            <span className="font-normal text-text-faint">Not set</span>
          )}
        </dd>
      </div>
  );
  if (!paired) {
    return (
      <dl
        className={`grid grid-cols-1 items-start gap-2.5 ${left.length > 0 && right.length > 0 ? "sm:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]" : ""}`}
      >
        {[left, right].filter((side) => side.length > 0).map((side, c) => (
          <div key={c} className="flex min-w-0 flex-col gap-2.5">
            {side.map((p, i) => tile(p, {}, `${c}${i}`))}
          </div>
        ))}
      </dl>
    );
  }
  return (
    <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      {left.map((p, i) => tile(p, place(left, 1, i), `l${i}`))}
      {right.map((p, i) => tile(p, place(right, 2, i), `r${i}`))}
    </dl>
  );
}

export function Th({
  children,
  align = "left",
  width,
  onSort,
  sorted,
  className = "",
  fit = false,
  wide = false,
}: {
  /** A row-number column: exactly as wide as its widest number, no spare room, no minimum. */
  fit?: boolean;
  /** A name column: may grow to WIDE_COLUMN_PX, past the usual cap, to show its longest name. */
  wide?: boolean;
  /** Extra classes, e.g. a left rule that starts a column group. */
  className?: string;
  /** Optional: a spacer column for row actions has no visible header text. */
  children?: ReactNode;
  align?: "left" | "right" | "center";
  /** A set width (capped at MAX_COLUMN_PX). Without one the column sizes to its content. */
  width?: string;
  onSort?: () => void;
  sorted?: "asc" | "desc" | false;
}) {
  const fullText = useContext(FullTextContext);
  const alignClass = align === "right" ? "text-right" : align === "center" ? "text-center" : "text-left";
  const text = typeof children === "string" ? children : undefined;
  const label = onSort ? (
    <button
      type="button"
      onClick={onSort}
      className={`inline-flex items-center gap-1 hover:text-text-base ${fullText ? "" : "max-w-full [&>span:first-child]:truncate"}`}
      // Names the action rather than leaving the button labelled by the column text
      // alone, which reads as "Application" with no hint that it does anything.
      title={`Sort by ${typeof children === "string" ? children : "this column"}`}
    >
      <span>{children}</span>
      <span aria-hidden="true" className={`shrink-0 ${sorted ? "text-accent" : "text-text-faint"}`}>
        {sorted === "asc" ? "▲" : sorted === "desc" ? "▼" : "↕"}
      </span>
    </button>
  ) : (
    children
  );
  return (
    <th
      style={width ? { width } : undefined}
      data-fit={fit ? "" : undefined}
      data-wide={wide ? "" : undefined}
      /*
        `aria-sort` belongs on the header cell, not on the button inside it. It is only
        defined for `columnheader`/`rowheader`, so on a `<button>` it is invalid ARIA that
        assistive technology ignores outright - the caret was communicating the state to
        sighted users and to nobody else. Set here it is announced with the column name, and
        it is also the one attribute a test can read to assert the rows and the arrow agree.

        Omitted entirely on a non-sortable column: `aria-sort="none"` means "sortable but not
        currently sorted", which would advertise a control that is not there.
      */
      aria-sort={
        onSort ? (sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : "none") : undefined
      }
      title={fullText ? undefined : text}
      // One line: a long name ends in "…" (full name on hover), so tables side by side keep one header height.
      className={`group/th sticky top-0 z-10 border-b border-border-base bg-bg-subtle px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-text-muted ${fullText ? "" : "overflow-hidden text-ellipsis whitespace-nowrap"} ${alignClass} ${className}`}
    >
      {label}
      <ResizeHandle />
    </th>
  );
}

/** The edge of a heading that is dragged to resize its column, or its block of columns. */
function ResizeHandle() {
  const resize = useContext(ColumnResizeContext);
  if (!resize) return null;
  return (
    <span
      // A pointer convenience; the layout it changes is not information a screen reader lacks.
      aria-hidden="true"
      data-resize-handle
      title="Drag to resize. Double-click to reset all columns."
      onPointerDown={(e) => resize.begin(e, e.currentTarget.parentElement as HTMLTableCellElement)}
      onDoubleClick={(e) => {
        e.stopPropagation();
        resize.reset();
      }}
      onClick={(e) => e.stopPropagation()}
      // An 8px grab area with a 2px line at the column edge: easy to hit without looking heavy.
      className="absolute top-0 right-0 bottom-0 z-10 w-2 cursor-col-resize touch-none select-none after:absolute after:top-1.5 after:bottom-1.5 after:right-0 after:w-0.5 after:rounded-full group-hover/th:after:bg-border-strong hover:after:!bg-accent [[data-inside-block]>&]:hidden"
    />
  );
}

/** A heading over several columns ("App", "Runtime image"), which are resized together. */
export function GroupTh({ span, title, children }: { span: number; title?: string; children: ReactNode }) {
  return (
    <th
      colSpan={span}
      title={title}
      className="group/th relative border-b border-l border-border-base bg-bg-subtle px-3 pt-2 pb-1 text-center text-[11px] font-semibold tracking-wide text-text-base uppercase"
    >
      {children}
      <ResizeHandle />
    </th>
  );
}

/*
  Every table row is the same height: no line in a cell ever wraps. Text that does not fit is
  cut with an ellipsis (the column can be widened, and hovering shows the full text); a row of
  chips stays on one line and is clipped (use <ChipLine> to show "+N" for what is hidden).
  Cells that deliberately carry a second line (name over a sub-line) keep both lines, each cut.
*/
const ONE_LINE_CELL =
  // max-w-0 lets the column decide the width; lifted while the table measures what its content needs
  "max-w-0 [[data-measuring]_&]:max-w-none overflow-hidden text-ellipsis whitespace-nowrap [&_*]:whitespace-nowrap " +
  // stacked parts (name over a sub-line, a column of badges) sit side by side on the one line
  "[&_:is(div,p,ul,ol,li):not(.flex,.inline-flex,[hidden])]:inline [&_.flex:not([hidden])]:inline-flex [&_.flex-col]:!flex-row [&_.flex-col]:!items-center [&_.flex-wrap]:flex-nowrap " +
  "[&_:is(div,p,li)+:is(div,p,ul,li)]:ml-1.5 [&_:is(div,p,ul,li)]:!mt-0 [&_:is(div,p)]:align-middle";

/** Two or more lines, each one line long and cut with "..." where the column is narrower. */
const STACKED_CELL =
  "max-w-0 [[data-measuring]_&]:max-w-none overflow-hidden [&>*]:block [&>*]:max-w-full [&>*]:truncate";

/** Sets a hover title with the cell's full text, only when the cell is actually cut. */
function showFullTextWhenCut(e: React.MouseEvent<HTMLElement>) {
  const el = e.currentTarget;
  const cut = el.scrollWidth > el.clientWidth + 1 || [...el.querySelectorAll("div,span")].some((c) => c.scrollWidth > c.clientWidth + 1);
  if (cut && !el.title) el.title = (el.innerText || "").replace(/\s+/g, " ").trim();
}

/**
 * Chips (versions, groups, tags) on one line: as many as fit, then "+N" whose hover lists the rest.
 */
export function ChipLine({
  items,
  render,
  label = (i) => i,
  className = "",
}: {
  items: string[];
  render: (item: string) => ReactNode;
  /** Text for the "+N" hover list; defaults to the item itself. */
  label?: (item: string) => string;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [fit, setFit] = useState(items.length);
  const sig = items.join("\u0000");
  useLayoutEffect(() => {
    const box = ref.current;
    if (!box) return;
    const measure = () => {
      const kids = [...box.querySelectorAll<HTMLElement>("[data-chip]")];
      kids.forEach((k) => (k.style.display = ""));
      const limit = box.clientWidth - 36; // room for "+N"
      let n = 0;
      for (const k of kids) {
        if (k.offsetLeft - box.offsetLeft + k.offsetWidth > (n === kids.length - 1 ? box.clientWidth : limit)) break;
        n++;
      }
      kids.forEach((k, i) => (k.style.display = i < n ? "" : "none"));
      setFit((prev) => (prev === n ? prev : n));
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(box);
    return () => ro.disconnect();
  }, [sig]);
  const hidden = items.slice(fit);
  return (
    <div ref={ref} className={`flex min-w-0 flex-nowrap items-center gap-1 overflow-hidden ${className}`}>
      {items.map((it) => (
        <span key={it} data-chip="" className="shrink-0">
          {render(it)}
        </span>
      ))}
      {hidden.length > 0 ? (
        <span data-chip-more="" className="shrink-0 text-[11px] text-text-muted" title={hidden.map(label).join(", ")}>
          +{hidden.length}
        </span>
      ) : null}
    </div>
  );
}

export function Td({
  children,
  align = "left",
  className = "",
  title,
  detail,
  detailLabel,
  rowSpan,
  stacked = false,
}: {
  children: ReactNode;
  /**
   * A name with a smaller line under it (an id, versions). Each line is still cut with "...",
   * but the lines stay stacked instead of being pulled onto one line.
   */
  stacked?: boolean;
  align?: "left" | "right" | "center";
  className?: string;
  title?: string;
  /** Spans this many rows, centred in their height: one cell for a group of rows. */
  rowSpan?: number;
  /** Where this cell goes in the row popup; set on any cell of a table to use the two-column popup. */
  detail?: DetailSide;
  /** The cell's label in the row popup, when it should differ from the column heading. */
  detailLabel?: string;
}) {
  const alignClass = align === "right" ? "text-right" : align === "center" ? "text-center" : "text-left";
  const fullText = useContext(FullTextContext);
  return (
    <td
      title={title}
      data-detail-side={detail}
      data-detail-label={detailLabel}
      onMouseEnter={title || fullText ? undefined : showFullTextWhenCut}
      rowSpan={rowSpan}
      className={`border-b border-border-base px-3 py-2 ${rowSpan && rowSpan > 1 ? "align-middle" : ""} ${fullText ? "[overflow-wrap:anywhere]" : stacked ? STACKED_CELL : `h-10 ${ONE_LINE_CELL}`} ${alignClass} ${className}`}
    >
      {children}
    </td>
  );
}

export function Tr({
  children,
  onClick,
  title,
}: {
  children: ReactNode;
  /** Makes the whole row open something: a pointer, and Enter or Space from the keyboard. */
  onClick?: () => void;
  title?: string;
}) {
  if (!onClick) return <tr className="hover:bg-bg-subtle">{children}</tr>;
  return (
    <tr
      data-row-action=""
      className="cursor-pointer hover:bg-bg-subtle focus:bg-bg-subtle focus:outline-none"
      tabIndex={0}
      title={title}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onClick();
        }
      }}
    >
      {children}
    </tr>
  );
}

// --- states ----------------------------------------------------------------

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <span role="status" aria-live="polite" className="inline-flex items-center gap-2 text-sm text-text-muted">
      <span
        aria-hidden="true"
        className="size-3.5 animate-spin rounded-full border-2 border-border-strong border-t-accent"
      />
      {label}
    </span>
  );
}

export function LoadingBlock({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center px-4 py-12">
      <Spinner label={label} />
    </div>
  );
}

/**
 * Where a section or tile row will appear once its data arrives: a spinner in a bordered box,
 * so the reader knows more is coming and the page does not jump as much when it lands.
 */
export function LoadingSection({ label = "Loading", title }: { label?: string; title?: string }) {
  return (
    <section className="mt-5">
      {title ? <h2 className="mb-2 text-sm font-semibold text-text-base">{title}</h2> : null}
      <div className="rounded-lg border border-border-base bg-bg-raised">
        <LoadingBlock label={label} />
      </div>
    </section>
  );
}

export function EmptyState({ title, hint }: { title: string; hint?: ReactNode }) {
  return (
    <div className="px-4 py-12 text-center">
      <p className="text-sm font-medium text-text-base">{title}</p>
      {hint ? <p className="mx-auto mt-1 max-w-md text-xs text-text-muted">{hint}</p> : null}
    </div>
  );
}

export function ErrorBanner({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : "Something went wrong";
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-danger bg-danger-subtle px-4 py-3"
    >
      <p className="text-sm text-danger">{message}</p>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="rounded border border-danger px-2 py-1 text-xs font-medium text-danger hover:bg-danger/10"
        >
          Retry
        </button>
      ) : null}
    </div>
  );
}

// --- controls --------------------------------------------------------------

export function Button({
  children,
  onClick,
  type = "button",
  variant = "secondary",
  disabled,
  size = "md",
  form,
  title,
  expanded,
}: {
  children: ReactNode;
  onClick?: () => void;
  type?: "button" | "submit";
  variant?: "primary" | "secondary" | "ghost" | "danger";
  disabled?: boolean;
  size?: "sm" | "md";
  /**
   * Id of a form this button submits. Lets a modal's footer button submit a
   * form in the modal body - they are siblings in the DOM, not ancestor and
   * descendant, so without this the button could not submit anything.
   */
  form?: string;
  title?: string;
  /** For a button that opens something under itself. */
  expanded?: boolean;
}) {
  const base =
    "inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50";
  const sizes = size === "sm" ? "px-2 py-1 text-xs" : "px-3 py-1.5 text-sm";
  const variants = {
    primary: "bg-accent text-white hover:bg-accent-hover",
    secondary: "border border-border-strong bg-bg-raised text-text-base hover:bg-bg-subtle",
    ghost: "text-text-muted hover:bg-bg-subtle hover:text-text-base",
    // Filled rather than outlined: a destructive action should not look like a
    // sibling of Cancel.
    danger: "bg-danger text-white hover:opacity-90",
  }[variant];
  return (
    <button
      type={type}
      form={form}
      title={title}
      aria-expanded={expanded}
      onClick={onClick}
      disabled={disabled}
      className={`${base} ${sizes} ${variants}`}
    >
      {children}
    </button>
  );
}

export function TextInput({
  value,
  onChange,
  placeholder,
  type = "text",
  id,
  autoComplete,
  required,
  autoFocus,
  ariaLabel,
  onKeyDown,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  type?: string;
  id?: string;
  autoComplete?: string;
  required?: boolean;
  autoFocus?: boolean;
  ariaLabel?: string;
  onKeyDown?: (e: React.KeyboardEvent<HTMLInputElement>) => void;
}) {
  return (
    <input
      id={id}
      type={type}
      value={value}
      required={required}
      autoFocus={autoFocus}
      autoComplete={autoComplete}
      aria-label={ariaLabel}
      placeholder={placeholder}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={onKeyDown}
      className="w-full rounded-md border border-border-strong bg-bg-raised px-2.5 py-1.5 text-sm text-text-base placeholder:text-text-faint focus:border-accent"
    />
  );
}

/** Lists longer than this get a search field at the top of the open list. */
const SELECT_SEARCH_FROM = 8;

/**
 * A single choice: a button showing the current option, opening a styled list in a portal
 * (so a card or modal cannot clip it). Long lists start with a search field, like the
 * multi-value filters. Keyboard: arrows move, Enter picks, Escape closes.
 */
export function Select<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
  id,
  disabled = false,
  footer,
}: {
  value: T;
  onChange: (value: T) => void;
  /** `hint`: a second, quiet line, only in the open list. */
  options: Array<{ value: T; label: string; hint?: string }>;
  ariaLabel?: string;
  id?: string;
  disabled?: boolean;
  /** Under the options, e.g. a link elsewhere. Called with a function that closes the list. */
  footer?: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [term, setTerm] = useState("");
  const [active, setActive] = useState(0);
  const [pos, setPos] = useState<{ top: number; left: number; width: number; up: boolean } | null>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const current = options.find((o) => o.value === value);
  const searchable = options.length > SELECT_SEARCH_FROM;
  const needle = term.trim().toLowerCase();
  const listed = needle ? options.filter((o) => o.label.toLowerCase().includes(needle)) : options;

  useEffect(() => {
    if (!open) return;
    const place = () => {
      const r = buttonRef.current?.getBoundingClientRect();
      if (!r) return;
      const width = Math.max(r.width, options.some((o) => o.hint) ? 290 : 220);
      const up = window.innerHeight - r.bottom < 300 && r.top > window.innerHeight - r.bottom;
      setPos({ top: up ? r.top - 4 : r.bottom + 4, left: Math.max(8, Math.min(r.left, window.innerWidth - width - 8)), width, up });
    };
    place();
    const onDown = (e: PointerEvent) => {
      const t = e.target as Node;
      if (!panelRef.current?.contains(t) && !buttonRef.current?.contains(t)) setOpen(false);
    };
    window.addEventListener("pointerdown", onDown);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("pointerdown", onDown);
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  useEffect(() => {
    if (open) {
      setTerm("");
      setActive(Math.max(0, options.findIndex((o) => o.value === value)));
    }
    // Only on opening: re-running on every options change would reset the cursor while typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  useEffect(() => {
    panelRef.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active, open]);

  const pick = (v: T) => {
    setOpen(false);
    buttonRef.current?.focus();
    if (v !== value) onChange(v);
  };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape" && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) return setOpen(true);
      setActive((i) => Math.max(0, Math.min(listed.length - 1, i + (e.key === "ArrowDown" ? 1 : -1))));
    } else if (e.key === "Enter" && open) {
      e.preventDefault();
      const o = listed[active];
      if (o) pick(o.value);
    }
  };

  return (
    <>
      <button
        ref={buttonRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={onKey}
        title={current?.label}
        data-select=""
        className="inline-flex h-[34px] max-w-full min-w-[10rem] items-center justify-between gap-2 rounded-md border border-border-strong bg-bg-raised px-2.5 text-left text-sm text-text-base focus:border-accent disabled:opacity-50"
      >
        <span className="truncate">{current?.label.trim() ?? ""}</span>
        <span aria-hidden="true" className="text-[10px] text-text-faint">
          ▼
        </span>
      </button>
      {open && pos
        ? createPortal(
            <div
              ref={panelRef}
              onKeyDown={onKey}
              style={{ left: pos.left, width: pos.width, ...(pos.up ? { bottom: window.innerHeight - pos.top } : { top: pos.top }) }}
              className="fixed z-[60] flex max-h-[320px] flex-col overflow-hidden rounded-lg border border-border-strong bg-bg-raised shadow-lg"
            >
              {searchable ? (
                <div className="border-b border-border-base p-2">
                  <TextInput
                    value={term}
                    onChange={(v) => {
                      setTerm(v);
                      setActive(0);
                    }}
                    placeholder="Search…"
                    ariaLabel={`Search ${ariaLabel ?? "options"}`}
                    autoFocus
                  />
                </div>
              ) : null}
              <ul role="listbox" aria-label={ariaLabel} className="min-h-0 flex-1 overflow-y-auto py-1">
                {listed.length === 0 ? (
                  <li className="px-3 py-2 text-xs text-text-faint">Nothing matches.</li>
                ) : (
                  listed.map((o, i) => (
                    <li
                      key={o.value}
                      data-index={i}
                      role="option"
                      aria-selected={o.value === value}
                      onPointerMove={() => setActive(i)}
                      onClick={() => pick(o.value)}
                      className={`flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm ${
                        i === active ? "bg-bg-subtle" : ""
                      } ${o.value === value ? "font-medium text-accent" : "text-text-base"}`}
                    >
                      <span className="w-3 shrink-0 text-xs" aria-hidden="true">
                        {o.value === value ? "✓" : ""}
                      </span>
                      <span className="whitespace-pre-wrap">
                        {o.label}
                        {o.hint ? <span className="nums block text-xs font-normal text-text-muted">{o.hint}</span> : null}
                      </span>
                    </li>
                  ))
                )}
              </ul>
              {footer ? <div className="border-t border-border-base">{footer(() => setOpen(false))}</div> : null}
            </div>,
            // Inside an open <dialog> when there is one: the dialog sits in the top layer, above body.
            buttonRef.current?.closest("dialog") ?? document.body,
          )
        : null}
    </>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  /** Greyed and inert. The caller is expected to say why nearby; a dead control is worse. */
  disabled?: boolean;
}) {
  return (
    <label
      className={`inline-flex items-center gap-1.5 text-sm select-none ${
        disabled ? "cursor-not-allowed text-text-faint" : "cursor-pointer text-text-muted"
      }`}
    >
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="size-3.5 accent-[var(--accent)] disabled:opacity-50"
      />
      {label}
    </label>
  );
}

// --- pagination ------------------------------------------------------------

export function Pagination({
  page,
  pageSize,
  total,
  totalPages,
  onPageChange,
  isFetching,
}: {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  isFetching?: boolean;
}) {
  if (total === 0) return null;
  const first = (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border-base px-4 py-2.5">
      <p className="nums text-xs text-text-muted">
        {first.toLocaleString()}-{last.toLocaleString()} of {total.toLocaleString()}
        {isFetching ? <span className="ml-2 text-text-faint">updating…</span> : null}
      </p>
      <div className="flex items-center gap-1.5">
        <Button size="sm" onClick={() => onPageChange(page - 1)} disabled={page <= 1}>
          ← Prev
        </Button>
        <span className="nums px-1 text-xs text-text-muted">
          {page} / {totalPages}
        </span>
        <Button size="sm" onClick={() => onPageChange(page + 1)} disabled={page >= totalPages}>
          Next →
        </Button>
      </div>
    </div>
  );
}

/** The page numbers to offer: all of them when few, else the ends and the current page's neighbours. */
function pageList(page: number, totalPages: number): Array<number | "gap"> {
  if (totalPages <= 7) return Array.from({ length: totalPages }, (_, i) => i + 1);
  const keep = new Set([1, totalPages, page - 1, page, page + 1].filter((p) => p >= 1 && p <= totalPages));
  const out: Array<number | "gap"> = [];
  let previous = 0;
  for (const p of [...keep].sort((a, b) => a - b)) {
    if (p - previous > 1) out.push("gap");
    out.push(p);
    previous = p;
  }
  return out;
}

/**
 * Numbered pages under a short table: "11-20 of 27  ‹ 1 2 3 ›". Hidden when everything fits
 * on one page, so a short list carries no control that does nothing.
 */
export function PageNumbers({
  page,
  pageSize,
  total,
  onPageChange,
  label = "Pages",
}: {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  /** Names the control for screen readers when a page has several. */
  label?: string;
}) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (totalPages <= 1) return null;
  const first = (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);
  const box =
    "nums inline-flex h-7 min-w-7 items-center justify-center rounded-md border px-2 text-xs transition-colors disabled:cursor-default disabled:opacity-40";
  const idle = `${box} border-border-strong bg-bg-raised text-text-base hover:bg-bg-subtle`;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border-base px-4 py-2.5">
      <p className="nums text-xs text-text-muted">
        {first.toLocaleString()}–{last.toLocaleString()} of {total.toLocaleString()}
      </p>
      <nav aria-label={label} className="flex items-center gap-1">
        <button type="button" className={idle} onClick={() => onPageChange(page - 1)} disabled={page <= 1} aria-label="Previous page">
          ‹
        </button>
        {pageList(page, totalPages).map((p, i) =>
          p === "gap" ? (
            <span key={`gap-${i}`} aria-hidden="true" className="px-1 text-xs text-text-faint">
              …
            </span>
          ) : (
            <button
              key={p}
              type="button"
              onClick={() => onPageChange(p)}
              aria-current={p === page ? "page" : undefined}
              aria-label={`Page ${p}`}
              className={p === page ? `${box} border-accent bg-accent font-semibold text-white` : idle}
            >
              {p}
            </button>
          ),
        )}
        <button type="button" className={idle} onClick={() => onPageChange(page + 1)} disabled={page >= totalPages} aria-label="Next page">
          ›
        </button>
      </nav>
    </div>
  );
}

/** Monospace inline code, for purls, SHAs, and image refs. */
export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span title={title} className="font-mono text-xs text-text-muted">
      {children}
    </span>
  );
}

// --- forms -----------------------------------------------------------------

export function Textarea({
  value,
  onChange,
  id,
  rows = 3,
  placeholder,
}: {
  value: string;
  onChange: (value: string) => void;
  id?: string;
  rows?: number;
  placeholder?: string;
}) {
  return (
    <textarea
      id={id}
      rows={rows}
      value={value}
      placeholder={placeholder}
      onChange={(e) => onChange(e.target.value)}
      className="w-full rounded-md border border-border-strong bg-bg-raised px-2.5 py-1.5 text-sm text-text-base placeholder:text-text-faint focus:border-accent"
    />
  );
}

/** A labelled form row. Wires the label to the control so clicking it focuses. */
export function FormRow({
  label,
  htmlFor,
  hint,
  error,
  children,
}: {
  label: string;
  htmlFor?: string;
  hint?: ReactNode;
  error?: string | undefined;
  children: ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="mb-1 block text-xs font-medium text-text-muted">
        {label}
      </label>
      {children}
      {error ? (
        <p className="mt-1 text-xs text-danger">{error}</p>
      ) : hint ? (
        <p className="mt-1 text-xs text-text-faint">{hint}</p>
      ) : null}
    </div>
  );
}

// --- modal -----------------------------------------------------------------

/**
 * Dialog built on the native `<dialog>` element.
 *
 * Using the platform element rather than a div with a high z-index gets focus
 * trapping, the top layer, inert background content, and Escape-to-close from
 * the browser - all things a hand-rolled overlay gets subtly wrong.
 */
export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
  wide,
  xl,
  side,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  /** The largest centred size, for editors with a list beside the fields. */
  xl?: boolean;
  /** A full-height panel at the right edge instead of a centred box: for editing one thing at length. */
  side?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  /**
   * Opens on mount and closes on unmount.
   *
   * Not `[open]`-driven: the early return below means this component only ever
   * exists while open, so an effect keyed on `open` could never observe the
   * false case - it would unmount first, leaving a still-open <dialog> to be
   * removed from the browser's top layer without ever being closed. Closing in
   * the cleanup is the only place that reliably runs.
   *
   * The early return is deliberate and worth the care: it unmounts the body,
   * which is what resets each dialog's form state and stops closed dialogs from
   * holding live queries.
   */
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog || !open) return;
    if (!dialog.open) dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
    };
  }, [open]);

  if (!open) return null;

  return (
    <dialog
      ref={ref}
      /*
       * Escape fires `cancel`, and preventing the default keeps the browser from
       * closing the dialog behind React's back - `onClose` unmounts it instead,
       * and the cleanup above performs the actual close.
       *
       * The native `close` event is deliberately NOT bound. Every way this dialog
       * can close is already React-initiated (Escape via `cancel`, the × button,
       * the footer buttons, a successful submit), so listening for `close` adds no
       * information - and it actively breaks a dialog that mounts already open.
       * `HTMLDialogElement.close()` queues its event rather than firing it
       * synchronously, and StrictMode double-invokes mount effects, so the cleanup
       * above runs once while the element is still connected: that queued `close`
       * would then arrive at a dialog React has just re-opened and tear down the
       * state that opened it. The symptom is a dialog that appears and vanishes in
       * the same frame, and only for callers that mount it open - which is why it
       * was reachable from "Accept risk" and from nowhere else.
       */
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      className={
        side
          ? "fixed inset-y-0 right-0 left-auto m-0 flex h-dvh max-h-dvh w-full max-w-xl flex-col border-l border-border-base bg-bg-raised p-0 text-text-base backdrop:bg-black/40 open:flex"
          : `m-auto w-[calc(100vw-2rem)] rounded-lg border border-border-base bg-bg-raised p-0 text-text-base backdrop:bg-black/50 ${
              xl ? "max-w-5xl" : wide ? "max-w-3xl" : "max-w-md"
            }`
      }
    >
      <div className="flex items-start justify-between gap-3 border-b border-border-base px-4 py-3">
        <h2 className="text-sm font-semibold text-text-base">{title}</h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close"
          className="-mr-1 -mt-0.5 rounded px-1.5 text-lg leading-none text-text-faint hover:bg-bg-subtle hover:text-text-base"
        >
          ×
        </button>
      </div>

      <div className={side ? "min-h-0 flex-1 overflow-y-auto px-5 py-4" : xl ? "max-h-[78vh] overflow-y-auto px-5 py-4" : "max-h-[70vh] overflow-y-auto px-4 py-4"}>{children}</div>

      {footer ? (
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border-base px-4 py-3">
          {footer}
        </div>
      ) : null}
    </dialog>
  );
}

/**
 * Destructive-action confirmation that requires typing the target's name.
 *
 * Reserved for operations that destroy retained history - deleting a
 * project takes its entire scan record with it. A plain "are you sure"
 * gets clicked through; typing the name does not happen by accident.
 */
export function ConfirmDeleteModal({
  open,
  onClose,
  onConfirm,
  title,
  confirmWord,
  busy,
  children,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  confirmWord: string;
  busy?: boolean;
  children: ReactNode;
}) {
  const [typed, setTyped] = useState("");

  // Reset between openings, or the previous confirmation would carry over and
  // arm the button before the user has read anything.
  useEffect(() => {
    if (open) setTyped("");
  }, [open]);

  const matches = typed.trim() === confirmWord;

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" onClick={onConfirm} disabled={!matches || busy}>
            {busy ? "Deleting…" : "Delete"}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm text-text-muted">
        {children}
        <FormRow label={`Type ${confirmWord} to confirm`} htmlFor="confirm-word">
          <TextInput id="confirm-word" value={typed} onChange={setTyped} autoFocus />
        </FormRow>
      </div>
    </Modal>
  );
}

// --- one-time secrets -------------------------------------------------------

/**
 * Displays a credential that the server will never show again.
 *
 * The copy button matters: these are 23 characters of deliberately
 * ambiguity-free but unmemorable text, and retyping one by hand is how a
 * "the password doesn't work" ticket gets created.
 */
export function SecretReveal({ label, value, note }: { label: string; value: string; note?: ReactNode }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard access can be refused (insecure origin, permissions policy).
      // The value is on screen and selectable, so this is not worth an error.
    }
  }

  return (
    <div className="rounded-md border border-warn bg-warn-subtle p-3">
      <p className="text-xs font-medium text-warn">{label}</p>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <code className="flex-1 rounded bg-bg-raised px-2 py-1.5 font-mono text-sm break-all text-text-base select-all">
          {value}
        </code>
        <Button size="sm" onClick={copy}>
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      {note ? <p className="mt-2 text-xs text-text-muted">{note}</p> : null}
    </div>
  );
}

/**
 * Inline error for a form submission, distinct from the page-level ErrorBanner.
 *
 * The field-level reasons matter more than the summary. A rejected body arrives as
 * "Body validation failed" plus a map of which field failed and why - and rendering only the
 * summary throws away the entire useful half of a message the API went to the trouble of
 * writing. That is what made a rejected SMTP host and a rejected Xray URL both read as an
 * unexplained refusal, with the actual sentence sitting unread in the response.
 */
export function FormError({ error }: { error: unknown }) {
  if (!error) return null;
  const message = error instanceof Error ? error.message : "Something went wrong";
  const fields = error instanceof ApiError ? error.fieldErrors : {};
  const entries = Object.entries(fields);

  return (
    <div role="alert" className="rounded-md border border-danger bg-danger-subtle px-3 py-2 text-xs text-danger">
      {message}
      {entries.length > 0 ? (
        <ul className="mt-1.5 space-y-1">
          {entries.map(([field, messages]) => (
            <li key={field}>
              {/* The path as the API names it. "_" is its key for a whole-body issue, which
                  has no field to point at. */}
              {field === "_" ? null : (
                <span className="font-medium">{humaniseFieldPath(field)}: </span>
              )}
              {messages.join(" ")}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/** Words that look wrong in sentence case. Only acronyms - see `humaniseFieldPath`. */
const ACRONYMS = new Set(["url", "id", "api", "smtp", "tls", "ssl", "ca", "cve", "sbom", "ci"]);

/**
 * `baseUrl` -> `Base URL`. Cosmetic.
 *
 * Deliberately not a map of field names to labels: one that has to be extended for every new
 * field degrades to a raw path for the newest one, which is the case where a reader most
 * needs help. Acronyms are a closed set rather than a growing list, so they are safe to
 * enumerate - and a missing one merely reads as `Url`, not as `connection.baseUrl`.
 */
function humaniseFieldPath(path: string): string {
  const leaf = path.split(".").pop() ?? path;
  const words = leaf
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .split(" ")
    .filter(Boolean);

  return words
    .map((word, index) => {
      if (ACRONYMS.has(word.toLowerCase())) return word.toUpperCase();
      return index === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word.toLowerCase();
    })
    .join(" ");
}

export interface MenuItem {
  label: string;
  onSelect: () => void;
  /** Shown in the danger colour, after a divider: Delete, and the like. */
  danger?: boolean;
  disabled?: boolean;
}

/**
 * A "More" button with a short menu of row actions.
 *
 * The list is placed with `position: fixed` from the button's position, so a menu opened on the
 * last row of a table inside a scrolling wrapper is not cut off. Arrow keys move between items,
 * Escape and a click elsewhere close it, and focus returns to the button.
 */
export function MenuButton({
  label = "More",
  items,
  ariaLabel,
  dots = false,
}: {
  label?: string;
  items: MenuItem[];
  ariaLabel?: string;
  /** Only three dots, for a table with low rows. Say in `ariaLabel` what the menu is for. */
  dots?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top?: number; bottom?: number; right: number }>({ right: 0 });
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  const close = (refocus = true) => {
    setOpen(false);
    if (refocus) button.current?.focus();
  };

  // Beside the button, and upwards when there is no room below for the whole list.
  const place = () => {
    if (!button.current) return;
    const r = button.current.getBoundingClientRect();
    const right = window.innerWidth - r.right;
    const below = window.innerHeight - r.bottom;
    setPos(below < items.length * 34 + 16 ? { bottom: window.innerHeight - r.top + 4, right } : { top: r.bottom + 4, right });
  };

  useLayoutEffect(() => {
    if (!open) return;
    place();
    menu.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus({ preventScroll: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, items.length]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!menu.current?.contains(e.target as Node) && !button.current?.contains(e.target as Node)) close(false);
    };
    // Follows the button when the page or the table scrolls, rather than closing under the pointer.
    document.addEventListener("mousedown", onDown);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const onKeyDown = (e: { key: string; preventDefault: () => void }) => {
    const all = [...(menu.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? [])];
    const at = all.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = e.key === "ArrowDown" ? (at + 1) % all.length : (at - 1 + all.length) % all.length;
      all[next]?.focus();
    } else if (e.key === "Tab") {
      close(false);
    }
  };

  const plain = items.filter((i) => !i.danger);
  const danger = items.filter((i) => i.danger);
  const item = (i: MenuItem) => (
    <button
      key={i.label}
      type="button"
      role="menuitem"
      disabled={i.disabled}
      onClick={() => {
        close();
        i.onSelect();
      }}
      className={`block w-full px-3 py-1.5 text-left text-sm whitespace-nowrap focus:outline-none disabled:opacity-40 ${
        i.danger ? "text-danger hover:bg-danger-subtle focus:bg-danger-subtle" : "text-text-base hover:bg-bg-subtle focus:bg-bg-subtle"
      }`}
    >
      {i.label}
    </button>
  );

  return (
    <>
      <button
        ref={button}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={ariaLabel}
        onClick={() => setOpen((o) => !o)}
        title={dots ? "Actions" : undefined}
        className={
          dots
            ? "inline-flex h-6 w-8 items-center justify-center rounded-md font-bold text-text-muted transition-colors hover:bg-neutral-subtle hover:text-text-base"
            : "inline-flex items-center justify-center gap-1 rounded-md border border-border-strong bg-bg-raised px-2 py-1 text-xs font-medium text-text-base transition-colors hover:bg-bg-subtle"
        }
      >
        {dots ? <span aria-hidden="true">⋯</span> : <>{label} <span aria-hidden="true">▾</span></>}
      </button>
      {/* At the page's top level: a pinned table cell is its own layer and would trap the list under later rows. */}
      {open ? createPortal(
        <div
          ref={menu}
          role="menu"
          onKeyDown={onKeyDown}
          style={{ position: "fixed", ...pos }}
          className="z-50 min-w-44 overflow-hidden rounded-md border border-border-base bg-bg-raised py-1 shadow-lg"
        >
          {plain.map(item)}
          {danger.length > 0 && plain.length > 0 ? <div className="my-1 h-px bg-border-base" /> : null}
          {danger.map(item)}
        </div>,
        document.body,
      ) : null}
    </>
  );
}

/**
 * "Filters": every narrowing filter of a table behind one button, so its header stays one
 * line high. The button shows how many are on, so a filtered list never looks complete.
 */
export function FilterButton({
  active,
  onClear,
  label = "Filters",
  children,
}: {
  /** How many filters differ from their defaults. */
  active: number;
  onClear?: () => void;
  label?: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; right: number }>({ top: 0, right: 0 });
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);

  const place = () => {
    const r = button.current?.getBoundingClientRect();
    if (r) setPos({ top: r.bottom + 4, right: Math.max(8, window.innerWidth - r.right) });
  };
  useLayoutEffect(() => {
    if (open) place();
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!panel.current?.contains(e.target as Node) && !button.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        button.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  return (
    <>
      <button
        ref={button}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className={`inline-flex items-center justify-center gap-1.5 rounded-md border px-3 py-1.5 text-sm font-medium transition-colors ${
          active > 0
            ? "border-accent bg-accent-subtle text-accent"
            : "border-border-strong bg-bg-raised text-text-base hover:bg-bg-subtle"
        }`}
      >
        Filters
        {active > 0 ? <span className="nums rounded-full bg-accent px-1.5 text-[10px] leading-4 text-white">{active}</span> : null}
        <span aria-hidden="true">▾</span>
      </button>
      {open
        ? createPortal(
            <div
              ref={panel}
              role="dialog"
              aria-label={label}
              style={{ position: "fixed", ...pos }}
              className="z-50 w-72 space-y-3 rounded-md border border-border-base bg-bg-raised p-3 shadow-lg [&_select]:w-full"
            >
              {children}
              <div className="flex justify-between border-t border-border-base pt-3">
                {onClear ? (
                  <Button size="sm" variant="ghost" disabled={active === 0} onClick={onClear}>
                    Clear filters
                  </Button>
                ) : (
                  <span />
                )}
                <Button size="sm" variant="primary" onClick={() => setOpen(false)}>
                  Done
                </Button>
              </div>
            </div>,
            document.body,
          )
        : null}
    </>
  );
}
