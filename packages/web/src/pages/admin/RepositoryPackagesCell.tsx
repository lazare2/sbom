import { Link } from "react-router";
import type { RepositoryListRow, RepositoryPackagesSummary } from "@sbom/shared";
import { Badge } from "../../components/ui.tsx";
import { formatDayMonthYear, formatNumber } from "../../lib/format.ts";

/** The packages of a repository in the list, in one cell. "Not read" and "not checked" never look like "none". */

export const packagesPage = (r: { serverId: string; repoId: number }) => `/admin/repository-list/${r.serverId}/${r.repoId}`;
export const packagesWord = (n: number) => `${formatNumber(n)} ${n === 1 ? "package" : "packages"}`;

/** "Vulnerable: 2 critical, 1 high", or why nothing can be said. */
export function vulnerableText(p: RepositoryPackagesSummary): string {
  const found = [p.critical ? `${formatNumber(p.critical)} critical` : null, p.high ? `${formatNumber(p.high)} high` : null, p.otherVulnerable ? `${formatNumber(p.otherVulnerable)} lower` : null].filter(Boolean);
  if (found.length > 0) return `Vulnerable: ${found.join(", ")}`;
  if (p.notChecked > 0) return p.notChecked === p.packages ? "Not checked yet" : "Nothing found so far";
  return "No known vulnerabilities";
}

/** The same in words, for the export. */
export function packagesText(r: RepositoryListRow): string {
  const p = r.packages;
  if (!p) return r.gone ? "" : r.checked === "checked" || r.checked === "linked" ? "On the project page" : r.checked === "probably" ? "Not read: probably checked" : "Not chosen";
  if (p.state === null) return "Waiting to be read";
  const state = { read: "Read", incomplete: "Incomplete", no_lock_file: "No lock file", none: "No npm or Composer files", not_read: "Could not be read" }[p.state];
  return p.end ? `${state}, not read any more` : state;
}

export function PackagesCell({ r }: { r: RepositoryListRow }) {
  const p = r.packages;
  if (!p || p.state === null) return <span className="block text-text-faint">{packagesText(r)}</span>;
  const open = (label: string) => (
    <Link to={packagesPage(r)} onClick={(e) => e.stopPropagation()} className="text-accent hover:underline">
      {label}
    </Link>
  );
  return (
    <>
      {p.malicious > 0 ? (
        <span className="block">
          <Badge tone="danger">{p.malicious === 1 ? "1 malicious package" : `${formatNumber(p.malicious)} malicious packages`}</Badge>
        </span>
      ) : null}
      {p.state === "none" ? (
        <span className="block text-text-muted">No npm or Composer files</span>
      ) : p.state === "no_lock_file" ? (
        <>
          <span className="block">
            <Badge tone="warn">No lock file</Badge>
          </span>
          <span className="block text-xs text-text-muted">Exact versions are not known</span>
        </>
      ) : p.state === "not_read" ? (
        <>
          <span className="block">
            <Badge tone="danger">Could not be read</Badge>
          </span>
          <span className="block text-xs">{open("Why")}</span>
        </>
      ) : (
        <>
          <span className="block" data-no-fit="">
            {open(packagesWord(p.packages))} {p.state === "incomplete" ? <Badge tone="warn">Incomplete</Badge> : null}
          </span>
          <span className="block text-xs text-text-muted">{vulnerableText(p)}</span>
          {p.notChecked > 0 && p.notChecked < p.packages ? <span className="block text-xs text-text-muted">{formatNumber(p.notChecked)} not checked yet</span> : null}
        </>
      )}
      {p.end ? <span className="block text-xs text-text-muted">Not read any more, goes on {formatDayMonthYear(p.end.removedOn)}</span> : null}
    </>
  );
}
