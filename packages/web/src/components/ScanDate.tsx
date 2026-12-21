import type { ReactNode } from "react";
import { formatDayMonthYear, formatTimeOfDay } from "../lib/format.ts";

/**
 * A scan or build date in a table or tile: dd-mm-yyyy, and under it the time (hh:mm:ss) in
 * smaller grey text, in the same cell. In running text use `formatDayMonthYearTime` instead.
 */
export function ScanDate({ iso, never = "never" }: { iso: string | null | undefined; never?: ReactNode }) {
  if (!iso) return <span className="text-text-faint">{never}</span>;
  return (
    // Block lines, not flex: table cells pull flex parts onto one line, block ones stay stacked.
    <span className="inline-block align-middle leading-tight">
      <span className="nums block whitespace-nowrap">{formatDayMonthYear(iso)}</span>
      <span className="nums block whitespace-nowrap text-[11px] leading-[13px] text-text-faint">{formatTimeOfDay(iso)}</span>
    </span>
  );
}
