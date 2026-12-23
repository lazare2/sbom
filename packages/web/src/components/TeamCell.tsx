import { Td, type DetailSide } from "./ui.tsx";

const NONE = { squad: "No squad", tribe: "No tribe" } as const;

/** A project's squads or tribes by name; "No squad" or "No tribe" when there is none. */
export function TeamNames({ names, kind }: { names: string[]; kind: keyof typeof NONE }) {
  return names.length > 0 ? <>{names.join(", ")}</> : <span className="text-text-faint">{NONE[kind]}</span>;
}

/** The same as a table cell: one line, cut with "…" when the names do not fit, all of them on hover. */
export function TeamCell({ names, kind, detail }: { names: string[]; kind: keyof typeof NONE; detail?: DetailSide }) {
  return (
    <Td className="truncate text-text-muted" title={names.join(", ") || NONE[kind]} detail={detail}>
      <TeamNames names={names} kind={kind} />
    </Td>
  );
}
