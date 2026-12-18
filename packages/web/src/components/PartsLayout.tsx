import { createContext, useContext, useState } from "react";
import { createPortal } from "react-dom";
import { Card, InfoTip } from "./ui.tsx";

/**
 * A settings page in two columns: the list of its parts on the left, the chosen part on the right
 * (Directory, Repositories).
 *
 * Each `Part` puts its entry into the list and, when chosen, its body into the pane. Parts stay
 * mounted while another is shown, so a half-filled form keeps what was typed, and each part can
 * work out its own status line with its own data.
 */
interface Panes {
  selected: string;
  select: (id: string) => void;
  list: HTMLElement | null;
  pane: HTMLElement | null;
}
const PanesContext = createContext<Panes | null>(null);

export function PartsLayout(props: { selected: string; onSelect: (id: string) => void; label: string; children: React.ReactNode }) {
  const [list, setList] = useState<HTMLElement | null>(null);
  const [pane, setPane] = useState<HTMLElement | null>(null);
  return (
    <PanesContext.Provider value={{ selected: props.selected, select: props.onSelect, list, pane }}>
      <div className="grid items-start gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
        <Card>
          <nav ref={setList} aria-label={props.label} className="flex flex-col gap-0.5 p-1.5" />
        </Card>
        <div ref={setPane} className="min-w-0" />
      </div>
      {props.children}
    </PanesContext.Provider>
  );
}

/** One part: an entry in the list on the left, its body on the right when chosen. */
export function Part(props: {
  id: string;
  /** Place in the list: parts can appear later (a saved server), and still sit where they belong. */
  order: number;
  title: string;
  subtitle: React.ReactNode;
  summary?: React.ReactNode;
  /** Greyed in the list: what has to happen before this part can be used. */
  unavailable?: string;
  /** Buttons at the right of the pane's heading. */
  actions?: React.ReactNode;
  children?: React.ReactNode;
}) {
  const panes = useContext(PanesContext);
  if (!panes?.list || !panes.pane) return null;
  const active = panes.selected === props.id;
  return (
    <>
      {createPortal(
        <button
          type="button"
          aria-current={active ? "true" : undefined}
          onClick={() => panes.select(props.id)}
          style={{ order: props.order }}
          className={`flex w-full min-w-0 flex-col items-start gap-0.5 rounded-md px-3 py-2.5 text-left transition-colors ${
            active ? "bg-accent-subtle" : "hover:bg-bg-subtle"
          }`}
        >
          <span
            className={`max-w-full truncate text-sm font-medium ${active ? "text-accent" : props.unavailable ? "text-text-faint" : "text-text-base"}`}
          >
            {props.title}
          </span>
          <span className="flex max-w-full min-w-0 items-center gap-1 truncate text-xs text-text-muted">
            {props.unavailable ? <span className="text-text-faint">{props.unavailable}</span> : props.summary}
          </span>
        </button>,
        panes.list,
      )}
      {active
        ? createPortal(
            <Card>
              <div className="flex items-center gap-2 border-b border-border-base px-4 py-3">
                <h2 className="min-w-0 flex-1 text-sm font-semibold text-text-base">{props.title}</h2>
                {props.actions}
                <InfoTip>{props.subtitle}</InfoTip>
              </div>
              <div className="pt-3">
                {props.unavailable ? <p className="p-4 pt-0 text-sm text-text-muted">{props.unavailable}.</p> : props.children}
              </div>
            </Card>,
            panes.pane,
          )
        : null}
    </>
  );
}
