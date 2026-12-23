import { Link } from "react-router";
import { formatDateTime, formatDayMonthYearTime, formatRelative } from "../lib/format.ts";

/** The build something was last seen in, and when: the one way every page shows it. */
export function LastSeen({ scanId, buildNumber, at }: { scanId: string; buildNumber?: string | null; at: string }) {
  if (!scanId) return <span className="text-text-faint">-</span>;
  const title = `${formatDateTime(at)} (${formatRelative(at)})`;
  const date = formatDayMonthYearTime(at);
  return (
    <span className="flex flex-wrap items-center gap-1.5 text-xs" title={title}>
      <Link to={`/scans/${scanId}`} className="text-accent hover:underline">
        {buildNumber ? `build ${buildNumber}` : date}
      </Link>
      {buildNumber ? <span className="text-text-muted">{date}</span> : null}
    </span>
  );
}
