import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import type { PackageSearchRow, VulnSeverity } from "@sbom/shared";
import { formatNumber } from "../lib/format.ts";
import { KevBadge, SeverityBadge } from "./Severity.tsx";
import { Badge, Button, EcosystemBadge, Modal, TextInput } from "./ui.tsx";
import { PackageVulnerabilities } from "./VulnerabilitySides.tsx";

/** From this many projects up, the list gets a filter box. */
const FILTER_FROM = 12;

/**
 * The popup of one Package Search row.
 *
 * Its own window rather than the tables' shared row popup, which copies the row: that one cannot
 * hold a working filter box, and the lists here are whole (a package can be in 80 projects and
 * in a dozen versions). Same look as the shared popup: tiles with the name above the value, a
 * wide left column and a narrow right one.
 */
export function PackageRowDialog({
  row,
  showEnvironment,
  showVulns,
  onClose,
}: {
  row: PackageSearchRow;
  showEnvironment: boolean;
  showVulns: boolean;
  onClose: () => void;
}) {
  const [filter, setFilter] = useState("");
  const v = row.vulnerabilities;
  const counted = showVulns && v && v.assessed && row.currentProjects > 0 ? v : null;
  const q = filter.trim().toLowerCase();
  const projects = counted ? counted.vulnerableProjectList.filter((n) => !q || n.toLowerCase().includes(q)) : [];

  return (
    <Modal
      open
      wide
      onClose={onClose}
      title={
        <span className="block">
          <span className="block text-lg font-semibold [overflow-wrap:anywhere]">{row.name}</span>
          {row.kind !== "library" ? (
            <span className="mt-1.5 flex text-xs font-normal">
              <Badge tone="info" title="Part of the runtime image rather than an application dependency.">
                {row.kind === "os" ? "operating system" : "runtime"}
              </Badge>
            </span>
          ) : null}
        </span>
      }
      footer={<Button onClick={onClose}>Close</Button>}
    >
      <dl className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="flex min-w-0 flex-col gap-2.5">
          <Tile label={showEnvironment ? "Environment · Ecosystem" : "Ecosystem"}>
            <span className="flex items-center gap-2">
              {showEnvironment ? <span className="text-sm font-medium">{row.environmentName}</span> : null}
              <EcosystemBadge ecosystem={row.ecosystem} />
            </span>
          </Tile>
          {counted ? (
            <Tile label={`Advisories – ${formatNumber(counted.advisoryList.length)}`}>
              {counted.advisoryList.length === 0 ? (
                <span className="font-normal text-text-faint">None known</span>
              ) : (
                <span className="grid grid-cols-[repeat(auto-fill,minmax(190px,1fr))] items-center gap-x-4 gap-y-1.5">
                  {counted.advisoryList.map((a) => (
                    <span key={a.display} className="inline-flex items-center gap-2">
                      <Link to={`/vulnerabilities/${encodeURIComponent(a.id)}`} className="font-mono text-xs text-accent hover:underline">
                        {a.display}
                      </Link>
                      <SeverityBadge severity={a.severity as VulnSeverity} />
                      {a.knownExploited ? <KevBadge /> : null}
                    </span>
                  ))}
                </span>
              )}
            </Tile>
          ) : null}
          {counted ? (
            <Tile label={`Vulnerable Projects – ${formatNumber(counted.vulnerableProjects)} of ${formatNumber(row.currentProjects)}`}>
              {counted.vulnerableProjectList.length === 0 ? (
                <span className="font-normal text-text-faint">None</span>
              ) : (
                <>
                  {counted.vulnerableProjectList.length >= FILTER_FROM ? (
                    <div className="mb-2 max-w-64 font-normal">
                      <TextInput
                        value={filter}
                        onChange={setFilter}
                        placeholder={`Filter ${formatNumber(counted.vulnerableProjectList.length)} projects…`}
                        ariaLabel="Filter the vulnerable projects"
                      />
                    </div>
                  ) : null}
                  <div className="max-h-56 overflow-y-auto pr-1">
                    <span className="grid grid-cols-[repeat(auto-fill,minmax(170px,1fr))] gap-x-4 gap-y-1.5">
                      {projects.map((n) => (
                        <Link
                          key={n}
                          to={`/projects?search=${encodeURIComponent(n)}`}
                          className="truncate font-mono text-xs text-accent hover:underline"
                          title={n}
                        >
                          {n}
                        </Link>
                      ))}
                    </span>
                    {projects.length === 0 ? <span className="text-xs font-normal text-text-faint">No project matches.</span> : null}
                  </div>
                </>
              )}
            </Tile>
          ) : null}
        </div>
        <div className="flex min-w-0 flex-col gap-2.5">
          {counted ? (
            <Tile label="Vulnerabilities">
              <PackageVulnerabilities what="Advisories" all={counted.advisories} counts={counted} kev={counted.knownExploited} />
            </Tile>
          ) : null}
          <Tile label={`Versions In Use – ${formatNumber(row.versionsInUse)}`}>
            {row.versionsInUse > 0 ? (
              <div className="max-h-56 overflow-y-auto pr-1">
                <span className="flex flex-col items-start gap-1">
                  {row.versionSample.map((ver) => (
                    <span key={ver} className="font-mono text-xs whitespace-nowrap">
                      {ver}
                    </span>
                  ))}
                  {row.versionSample.length < row.versionsInUse ? (
                    <span className="font-mono text-xs text-text-faint">unknown version</span>
                  ) : null}
                </span>
              </div>
            ) : (
              <span className="font-normal text-text-faint">None now · {formatNumber(row.versionsEver)} before</span>
            )}
          </Tile>
        </div>
      </dl>
    </Modal>
  );
}

/** One labelled box of a row popup; the list search popup uses it too. */
export function Tile({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-border-base bg-bg-subtle/60 px-3.5 py-2.5 shadow-[0_1px_0_rgb(0_0_0/0.03)]">
      <dt className="mb-1.5 text-[11px] font-semibold tracking-wide text-text-muted uppercase">{label}</dt>
      <dd className="min-w-0 text-sm font-medium text-text-base">{children}</dd>
    </div>
  );
}
