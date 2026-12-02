import { createPortal } from "react-dom";
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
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

export type BadgeTone = "neutral" | "ok" | "warn" | "danger" | "info" | "accent";

const BADGE_TONES: Record<BadgeTone, string> = {
  neutral: "bg-neutral-subtle text-text-muted",
  ok: "bg-ok-subtle text-ok",
  warn: "bg-warn-subtle text-warn",
  danger: "bg-danger-subtle text-danger",
  info: "bg-info-subtle text-info",
  accent: "bg-accent-subtle text-accent",
};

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
 * Application status.
 *
 * `pending_confirmation` renders as "Unconfirmed" in a warning tone. That
 * wording is deliberate: the raw enum value reads like a workflow state, whereas
 * a reader needs to know the data is real but the application record is not yet
 * vouched for.
 */
export function StatusBadge({ status }: { status: string }) {
  const tone: BadgeTone =
    status === "active" ? "ok" : status === "pending_confirmation" ? "warn" : "neutral";
  const title =
    status === "pending_confirmation"
      ? "Auto-created from a scan whose app_name matched no known application. Awaiting admin confirmation."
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
    <div className={`rounded-lg border border-border-base bg-bg-raised ${className}`}>{children}</div>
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
        <div className="ml-auto flex shrink-0 flex-wrap items-center justify-end gap-2 [&_button]:h-8 [&_button]:px-3 [&_button]:text-xs [&_input:not([type=checkbox])]:h-8 [&_input:not([type=checkbox])]:py-0 [&_input:not([type=checkbox])]:text-xs [&_select]:h-8 [&_select]:py-0 [&_select]:text-xs">
          {actions}
        </div>
      ) : null}
    </div>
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

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-text-base">{title}</h1>
        {subtitle ? <div className="mt-1 text-sm text-text-muted">{subtitle}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

/** A labelled value, for detail panels. */
export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium uppercase tracking-wide text-text-faint">{label}</dt>
      <dd className="mt-0.5 truncate text-sm text-text-base">{children}</dd>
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
 * The default minimum for a column that names an application.
 *
 * A minimum rather than a width: these columns had no width at all and were squeezed by
 * their fixed-width neighbours until every name wrapped. A fixed 280px would fix that and
 * also cap the column in a table that used to give names more room.
 */
export const NAME_COLUMN_MIN_WIDTH = "280px";

/** Narrowest a column can be dragged to. Below this the header text is unreadable. */
const MIN_RESIZED_COLUMN_PX = 48;

interface ColumnResize {
  begin: (event: React.PointerEvent, th: HTMLTableCellElement) => void;
  reset: () => void;
}

const ColumnResizeContext = createContext<ColumnResize | null>(null);

/**
 * The key a table's widths are remembered under: its column headings.
 *
 * Derived rather than passed so that every table gets resizing without each call site
 * inventing an id. The headings identify a table well, and two tables that share every
 * heading are the same table as far as a reader's column preferences go - the same list on
 * two different applications, for instance. A table that shows or hides a column gets a
 * separate entry per layout, which is correct: the stored widths are positional.
 *
 * The sort carets are stripped because they change on every click.
 */
function columnKey(table: HTMLTableElement): string | null {
  const row = table.tHead?.rows[0];
  if (!row) return null;
  const labels = Array.from(row.cells, (cell) => (cell.textContent ?? "").replace(/[↕▲▼]/g, "").trim());
  return `sbom.columns:${labels.join("|")}`;
}

function readWidths(key: string, columns: number): number[] | null {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (
      Array.isArray(parsed) &&
      parsed.length === columns &&
      parsed.every((w) => typeof w === "number" && Number.isFinite(w) && w > 0)
    ) {
      return parsed as number[];
    }
  } catch {
    // Storage blocked or the entry is corrupt: fall back to the default layout.
  }
  return null;
}

function writeWidths(key: string, widths: number[] | null) {
  try {
    if (widths) window.localStorage.setItem(key, JSON.stringify(widths.map(Math.round)));
    else window.localStorage.removeItem(key);
  } catch {
    // A width that is not remembered is a convenience lost, not an error.
  }
}

/**
 * A table whose columns can be resized by dragging the edge of any heading.
 *
 * The browser lays the table out as before until somebody drags. At that moment every
 * column's rendered width is measured and frozen into a `<colgroup>` under fixed layout, so
 * widening one column does not make the browser quietly reshuffle all the others - which is
 * what automatic layout would do, and what makes resizing feel broken.
 *
 * Widths are remembered per browser (see `columnKey`). Double-clicking any handle returns the
 * table to its default layout.
 */
export function Table({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLTableElement>(null);
  const [layout, setLayout] = useState<{ key: string; widths: number[] | null } | null>(null);

  /*
    Runs after every render rather than once: a table can gain or lose a column (findings
    appear when scanning is switched on), and that is a different layout with its own key.
    It only sets state when the key actually changed, so it settles after one pass.
  */
  useLayoutEffect(() => {
    const table = ref.current;
    if (!table) return;
    const key = columnKey(table);
    if (!key || key === layout?.key) return;
    const columns = table.tHead?.rows[0]?.cells.length ?? 0;
    setLayout({ key, widths: readWidths(key, columns) });
  });

  const resize = useMemo<ColumnResize>(
    () => ({
      begin(event, th) {
        const table = ref.current;
        const key = table ? columnKey(table) : null;
        const row = table?.tHead?.rows[0];
        if (!table || !key || !row) return;
        event.preventDefault();
        event.stopPropagation();

        const start = Array.from(row.cells, (cell) => cell.getBoundingClientRect().width);
        const index = th.cellIndex;
        const originX = event.clientX;
        let current = start;
        setLayout({ key, widths: start });

        const move = (e: PointerEvent) => {
          current = start.slice();
          current[index] = Math.max(MIN_RESIZED_COLUMN_PX, start[index]! + e.clientX - originX);
          setLayout({ key, widths: current });
        };
        const end = () => {
          window.removeEventListener("pointermove", move);
          window.removeEventListener("pointerup", end);
          window.removeEventListener("pointercancel", end);
          document.body.style.removeProperty("cursor");
          document.body.style.removeProperty("user-select");
          writeWidths(key, current);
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
        writeWidths(key, null);
        setLayout({ key, widths: null });
      },
    }),
    [],
  );

  const widths = layout?.widths ?? null;
  return (
    <ColumnResizeContext.Provider value={resize}>
      <table
        ref={ref}
        data-resized={widths ? "" : undefined}
        className={`border-collapse text-sm ${widths ? "" : "w-full"}`}
        style={
          widths
            ? {
                tableLayout: "fixed",
                width: `${widths.reduce((sum, w) => sum + w, 0)}px`,
                minWidth: "100%",
              }
            : undefined
        }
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
    </ColumnResizeContext.Provider>
  );
}

export function Th({
  children,
  align = "left",
  width,
  minWidth,
  onSort,
  sorted,
  className = "",
}: {
  /** Extra classes, e.g. a left rule that starts a column group. */
  className?: string;
  /** Optional: a spacer column for row actions has no visible header text. */
  children?: ReactNode;
  align?: "left" | "right" | "center";
  width?: string;
  /**
   * A floor for the column under automatic layout, which can still grow past it. Use
   * `NAME_COLUMN_MIN_WIDTH` for application names.
   */
  minWidth?: string;
  onSort?: () => void;
  sorted?: "asc" | "desc" | false;
}) {
  const resize = useContext(ColumnResizeContext);
  const alignClass = align === "right" ? "text-right" : align === "center" ? "text-center" : "text-left";
  const label = onSort ? (
    <button
      type="button"
      onClick={onSort}
      className="inline-flex items-center gap-1 hover:text-text-base"
      // Names the action rather than leaving the button labelled by the column text
      // alone, which reads as "Application" with no hint that it does anything.
      title={`Sort by ${typeof children === "string" ? children : "this column"}`}
    >
      {children}
      <span aria-hidden="true" className={sorted ? "text-accent" : "text-text-faint"}>
        {sorted === "asc" ? "▲" : sorted === "desc" ? "▼" : "↕"}
      </span>
    </button>
  ) : (
    children
  );
  return (
    <th
      style={width ? { width } : undefined}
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
      className={`group/th sticky top-0 z-10 border-b border-border-base bg-bg-subtle px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-text-muted ${alignClass} ${className}`}
    >
      {minWidth ? <div style={{ minWidth }}>{label}</div> : label}
      {resize ? (
        <span
          // A pointer convenience; the layout it changes is not information a screen reader lacks.
          aria-hidden="true"
          title="Drag to resize. Double-click to reset all columns."
          onPointerDown={(e) => resize.begin(e, e.currentTarget.parentElement as HTMLTableCellElement)}
          onDoubleClick={(e) => {
            e.stopPropagation();
            resize.reset();
          }}
          onClick={(e) => e.stopPropagation()}
          className="absolute top-0 right-0 bottom-0 w-1.5 cursor-col-resize touch-none select-none group-hover/th:bg-border-strong hover:!bg-accent"
        />
      ) : null}
    </th>
  );
}

export function Td({
  children,
  align = "left",
  className = "",
  title,
}: {
  children: ReactNode;
  align?: "left" | "right" | "center";
  className?: string;
  title?: string;
}) {
  const alignClass = align === "right" ? "text-right" : align === "center" ? "text-center" : "text-left";
  return (
    <td title={title} className={`border-b border-border-base px-3 py-2 [overflow-wrap:anywhere] ${alignClass} ${className}`}>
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
}: {
  value: T;
  onChange: (value: T) => void;
  options: Array<{ value: T; label: string }>;
  ariaLabel?: string;
  id?: string;
  disabled?: boolean;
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
      const width = Math.max(r.width, 220);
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
                      <span className="whitespace-pre-wrap">{o.label}</span>
                    </li>
                  ))
                )}
              </ul>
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
  title: string;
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
 * Reserved for operations that destroy retained history - deleting an
 * application takes its entire scan record with it. A plain "are you sure"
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
export function MenuButton({ label = "More", items, ariaLabel }: { label?: string; items: MenuItem[]; ariaLabel?: string }) {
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
        className="inline-flex items-center justify-center gap-1 rounded-md border border-border-strong bg-bg-raised px-2 py-1 text-xs font-medium text-text-base transition-colors hover:bg-bg-subtle"
      >
        {label} <span aria-hidden="true">▾</span>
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
