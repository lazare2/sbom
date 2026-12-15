import { useState, type ReactNode } from "react";
import { Button, FormError, LoadingBlock, Modal, TextInput } from "./ui.tsx";

/**
 * The one frame every People & access editor uses (squad, tribe, user): a fixed size, so
 * switching tabs never resizes it; underline tabs under the title; one footer that names the
 * unsaved changes and saves them all at once.
 */
export function ManageDialog({
  open = true,
  onClose,
  kind,
  title,
  subtitle,
  tabs,
  tab,
  onTab,
  changes,
  saving,
  error,
  onSave,
  saveLabel = "Save changes",
  loading,
  top,
  onDelete,
  deleteLabel = "Delete",
  children,
}: {
  open?: boolean;
  onClose: () => void;
  /** "Squad", "Tribe", "User": printed small above the title. */
  kind: string;
  title: string;
  subtitle?: ReactNode;
  tabs: Array<{ id: string; label: string }>;
  tab: string;
  onTab: (id: string) => void;
  /** What saving would do, e.g. ["2 added", "1 removed"]. Empty: nothing to save. */
  changes: string[];
  saving: boolean;
  error?: unknown;
  /** Absent: a read-only dialog with only Close. */
  onSave?: () => void;
  saveLabel?: string;
  loading?: boolean;
  /** Always in view above the tabs' content. */
  top?: ReactNode;
  /** Shown as a red button at the right end of the tab row; absent: no button. */
  onDelete?: () => void;
  deleteLabel?: string;
  children: ReactNode;
}) {
  const dirty = changes.length > 0;
  const close = () => {
    if (dirty && !saving && !window.confirm("Close without saving your changes?")) return;
    onClose();
  };
  return (
    <Modal
      open={open}
      onClose={close}
      xl
      title={`${kind}: ${title}`}
      footer={
        <>
          <span className={`mr-auto text-xs ${dirty ? "font-medium text-warn" : "text-text-muted"}`}>
            {dirty ? `Not saved yet: ${changes.join(", ")}` : "No changes"}
          </span>
          <Button onClick={close} disabled={saving}>
            {onSave ? "Cancel" : "Close"}
          </Button>
          {onSave ? (
            <Button variant="primary" disabled={!dirty || saving} onClick={onSave}>
              {saving ? "Saving…" : saveLabel}
            </Button>
          ) : null}
        </>
      }
    >
      {/* Fixed height: the dialog keeps its size whatever the tab holds. */}
      <div className="-mx-5 -my-4 flex h-[min(600px,70vh)] flex-col">
        <div className="border-b border-border-base px-5 pt-3">
          {subtitle ? <div className="mb-2 text-xs text-text-muted">{subtitle}</div> : null}
          <FormError error={error} />
          {top}
          <div className="flex items-end gap-1">
          <div role="tablist" aria-label={`${kind} settings`} className="flex flex-wrap gap-1">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => onTab(t.id)}
                className={`-mb-px border-b-2 px-3.5 py-2 text-sm transition-colors ${
                  tab === t.id ? "border-accent font-semibold text-accent" : "border-transparent text-text-muted hover:text-text-base"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
          {onDelete ? (
            <span className="mb-1.5 ml-auto">
              <Button size="sm" variant="danger" onClick={onDelete} disabled={saving}>
                {deleteLabel}
              </Button>
            </span>
          ) : null}
          </div>
        </div>
        <div className="min-h-0 flex-1">{loading ? <LoadingBlock label="Loading" /> : children}</div>
      </div>
    </Modal>
  );
}

/**
 * Tabs inside a Manage tab (Access: Squads, Projects, Groups…): the segmented look, smaller than
 * the tabs along the top, so the two levels are not mistaken for one another.
 */
export function InnerTabs({
  tabs,
  tab,
  onTab,
  label,
}: {
  tabs: Array<{ id: string; label: string }>;
  tab: string;
  onTab: (id: string) => void;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="inline-flex flex-wrap gap-1 rounded-md bg-bg-subtle p-0.5 ring-1 ring-border-base">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={tab === t.id}
          onClick={() => onTab(t.id)}
          className={`rounded px-3 py-1.5 text-xs transition-colors ${
            tab === t.id ? "bg-bg-raised font-semibold text-text-base shadow-sm" : "text-text-muted hover:text-text-base"
          }`}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

/** An Access tab: what decides it on top (inner tabs, the Sees switch), its pane under it. */
export function AccessFrame({ head, children }: { head: ReactNode; children: ReactNode }) {
  return (
    <div className="flex h-full flex-col">
      <div className="space-y-3 border-b border-border-base px-5 py-3">{head}</div>
      <div className="min-h-0 flex-1">{children}</div>
    </div>
  );
}

export interface PaneRow {
  id: string;
  name: string;
  sub?: string;
  /** Role dropdown or a type tag. */
  middle?: ReactNode;
  /** Short right-hand fact: "9 projects", "Production". */
  third?: string;
  isNew?: boolean;
  /** Absent: the row cannot be removed here (a directory-linked squad). */
  onRemove?: () => void;
}

export interface AddRow {
  id: string;
  name: string;
  sub?: string;
  onAdd: () => void;
}

/**
 * What it has (left, searchable, remove on each row) beside what can be added (right, with
 * search and optional Groups | Projects style switch). Both lists scroll inside the
 * fixed frame.
 */
export function TwoPane({
  leftTitle,
  leftCount,
  headers,
  rows,
  leftPlaceholder = "Search…",
  emptyLeft = "Nothing yet.",
  rightTitle,
  segments,
  segment,
  onSegment,
  search,
  onSearch,
  rightPlaceholder = "Search…",
  addRows,
  addLoading,
  rightHint,
  rightNote,
  rightReplacement,
}: {
  leftTitle: string;
  leftCount?: string;
  headers: [string, string, string];
  rows: PaneRow[];
  leftPlaceholder?: string;
  emptyLeft?: string;
  rightTitle: string;
  segments?: Array<{ id: string; label: string }>;
  segment?: string;
  onSegment?: (id: string) => void;
  search: string;
  onSearch: (v: string) => void;
  rightPlaceholder?: string;
  addRows: AddRow[];
  addLoading?: boolean;
  rightHint?: ReactNode;
  /** A warning above the add list (list cut short). */
  rightNote?: ReactNode;
  /** Shown instead of the add list (nothing can be added here, and why). */
  rightReplacement?: ReactNode;
}) {
  const [leftQuery, setLeftQuery] = useState("");
  const q = leftQuery.trim().toLowerCase();
  const shown = q ? rows.filter((r) => `${r.name} ${r.sub ?? ""}`.toLowerCase().includes(q)) : rows;
  const cols = "grid-cols-[minmax(0,1fr)_150px_110px_64px]";

  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(0,1fr)_340px]">
      <div className="flex min-h-0 flex-col gap-2 border-r border-border-base px-5 py-4">
        <div className="flex items-baseline justify-between">
          <h3 className="text-sm font-semibold text-text-base">{leftTitle}</h3>
          <span className="text-xs text-text-muted">{leftCount ?? `${rows.length} in total`}</span>
        </div>
        <TextInput value={leftQuery} onChange={setLeftQuery} placeholder={leftPlaceholder} ariaLabel={leftPlaceholder} />
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-md border border-border-base">
          <div className={`grid ${cols} gap-2 border-b border-border-base bg-bg-subtle px-3 py-1.5 text-[11px] font-semibold tracking-wide text-text-muted uppercase`}>
            <span>{headers[0]}</span>
            <span>{headers[1]}</span>
            <span>{headers[2]}</span>
            <span />
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {shown.length === 0 ? (
              <p className="p-4 text-xs text-text-muted">{rows.length === 0 ? emptyLeft : "Nothing matches."}</p>
            ) : (
              shown.map((r) => (
                <div key={r.id} className={`grid ${cols} items-center gap-2 border-b border-border-base/60 px-3 py-2`}>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-text-base" title={r.name}>
                      {r.name}
                    </div>
                    {r.sub ? (
                      <div className="truncate text-[11px] text-text-muted" title={r.sub}>
                        {r.sub}
                      </div>
                    ) : null}
                  </div>
                  <div className="min-w-0 [&_[data-select]]:w-full [&_[data-select]]:min-w-0">{r.middle}</div>
                  <div className="truncate text-xs text-text-muted" title={r.third}>
                    {r.third}
                  </div>
                  <div className="flex items-center justify-end gap-1.5">
                    {r.isNew ? (
                      <span className="rounded bg-ok-subtle px-1.5 text-[10px] font-semibold text-ok">NEW</span>
                    ) : null}
                    {r.onRemove ? (
                      <button
                        type="button"
                        onClick={r.onRemove}
                        aria-label={`Remove ${r.name}`}
                        title="Remove"
                        className="size-[26px] rounded-md border border-border-strong text-sm leading-none text-text-muted hover:border-danger hover:text-danger"
                      >
                        ×
                      </button>
                    ) : null}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="flex min-h-0 flex-col gap-2 bg-bg-subtle/60 px-4 py-4">
        <h3 className="text-sm font-semibold text-text-base">{rightTitle}</h3>
        {rightReplacement ?? (
          <>
            {segments ? (
              <div role="tablist" className="flex gap-1 rounded-md bg-bg-subtle p-0.5 ring-1 ring-border-base">
                {segments.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    role="tab"
                    aria-selected={segment === s.id}
                    onClick={() => onSegment?.(s.id)}
                    className={`flex-1 rounded px-2 py-1.5 text-xs transition-colors ${
                      segment === s.id ? "bg-bg-raised font-semibold text-text-base shadow-sm" : "text-text-muted hover:text-text-base"
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
              </div>
            ) : null}
            <TextInput value={search} onChange={onSearch} placeholder={rightPlaceholder} ariaLabel={rightPlaceholder} />
            {rightNote}
            <div className="min-h-0 flex-1 overflow-y-auto rounded-md border border-border-base bg-bg-raised">
              {addLoading && addRows.length === 0 ? (
                <LoadingBlock label="Loading" />
              ) : addRows.length === 0 ? (
                <p className="p-4 text-xs text-text-muted">Nothing left to add that matches.</p>
              ) : (
                addRows.map((r) => (
                  <div key={r.id} className="flex items-center gap-2 border-b border-border-base/60 px-3 py-1.5">
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm text-text-base" title={r.name}>
                        {r.name}
                      </div>
                      {r.sub ? <div className="truncate text-[11px] text-text-muted">{r.sub}</div> : null}
                    </div>
                    <Button size="sm" onClick={r.onAdd}>
                      Add
                    </Button>
                  </div>
                ))
              )}
            </div>
          </>
        )}
        {rightHint ? <p className="text-[11px] text-text-muted">{rightHint}</p> : null}
      </div>
    </div>
  );
}

/** A small tag naming what a granted row is. */
export function TypeTag({ kind }: { kind: "group" | "project" | "squad" | "tribe" }) {
  const tone =
    kind === "group"
      ? "bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-200"
      : kind === "project"
        ? "bg-sky-100 text-sky-800 dark:bg-sky-900/40 dark:text-sky-200"
        : "bg-bg-subtle text-text-muted";
  const label = { group: "Group", project: "Project", squad: "Squad", tribe: "Tribe" }[kind];
  return <span className={`rounded px-2 py-0.5 text-[11px] font-medium ${tone}`}>{label}</span>;
}

/** Counts adds, removals and changed values between a saved and an edited list of ids. */
export function diffCount(saved: string[], now: string[]): { added: number; removed: number } {
  return { added: now.filter((x) => !saved.includes(x)).length, removed: saved.filter((x) => !now.includes(x)).length };
}

export function changeWords(added: number, removed: number, roles = 0): string[] {
  const out: string[] = [];
  if (added) out.push(`${added} added`);
  if (removed) out.push(`${removed} removed`);
  if (roles) out.push(`${roles} role ${roles === 1 ? "change" : "changes"}`);
  return out;
}
