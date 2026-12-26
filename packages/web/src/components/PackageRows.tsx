import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";
import {
  FINDING_SHOW_LABELS,
  findingShows,
  requiresJustification,
  shownId,
  sourceKnown,
  sourceLine,
  VEX_JUSTIFICATION_LABELS,
  VEX_STATUS_HINTS,
  VEX_STATUS_LABELS,
  vexJustifications,
  vexStatuses,
  type FindingShow,
  type PackageRow,
  type PackageRowsReport,
  type PackageSection,
  type SourceStatus,
  type VexJustification,
  type VexStatus,
  type VulnerabilityFinding,
  staysOpenShort, staysOpenText,
} from "@sbom/shared";
import { advisoryHeadline } from "../lib/advisory.ts";
import { formatNumber } from "../lib/format.ts";
import { useAcceptRisks } from "../lib/mutations.ts";
import { useRowFindings } from "../lib/queries.ts";
import { fetchAllPages } from "./ExportTable.tsx";
import { MajorUpgradeBadge } from "./ScannerSources.tsx";
import { KevBadge, SEVERITY_ORDER, SeverityBadge, SeverityBar } from "./Severity.tsx";
import { FromSourceBadge } from "./SourcePackages.tsx";
import { Badge, Button, Checkbox, EmptyState, ErrorBanner, FormError, FormRow, LoadingBlock, MenuButton, Modal, Mono, Pagination, Select, Textarea } from "./ui.tsx";

/**
 * The findings of a build by package: one row is one package and one next step.
 *
 * One line for each, 40px high: how bad, which package, how many findings, and the fix. What to do in
 * words and the vulnerabilities are under the row when it is opened; what each scanner said is only in
 * the popup of one finding.
 *
 * Its own table rather than `Table` from ui.tsx: a row opens under itself, and on a phone it takes two
 * lines instead of a table to push sideways.
 */

/** Opens one finding; `all` are the same vulnerability in the other packages of the row. */
export type OpenFinding = (finding: VulnerabilityFinding, all: VulnerabilityFinding[]) => void;

/** Not "packages": one with a fix for a part of its findings has two rows. */
const items = (n: number) => `${formatNumber(n)} ${n === 1 ? "item" : "items"}`;
const findings = (n: number) => `${formatNumber(n)} ${n === 1 ? "finding" : "findings"}`;

// ---- above the table ----------------------------------------------------------------------------

/** What can be done, with how many findings each. The two sides stay two numbers. */
export function showOptions(shows: PackageRowsReport["shows"] | undefined, scope: "app" | "os" | "all", value: FindingShow) {
  return findingShows
    .filter((show) => show !== "waiting" || value === show || (shows?.app.waiting ?? 0) + (shows?.os.waiting ?? 0) > 0)
    .map((show) => {
      const app = `Application ${formatNumber(shows?.app[show] ?? 0)}`;
      const os = `Runtime image ${formatNumber(shows?.os[show] ?? 0)}`;
      return {
        value: show,
        label: show === "all" ? "Show all" : FINDING_SHOW_LABELS[show],
        ...(shows ? { hint: scope === "all" ? `${app} · ${os}` : scope === "app" ? app : os } : {}),
      };
    });
}

/** Shown whenever the project's own packages were not checked, so a short list is not read as a clean one. */
export function SourceBadge({ status }: { status: SourceStatus | null | undefined }) {
  if (!status || sourceKnown(status.state)) return null;
  const why = [`${sourceLine(status)}.`, "Vulnerabilities in packages that only the project's lock file lists are missing here.", status.why].filter(Boolean).join(" ");
  return (
    <span role="status">
      <Badge title={why}>
        Source not checked<span className="sr-only">. {why}</span>
      </Badge>
    </span>
  );
}

// ---- the table ------------------------------------------------------------------------------------

export function PackageRowsTable({
  report,
  isLoading,
  isFetching,
  error,
  onRetry,
  path,
  params,
  filtered,
  source,
  projectId,
  canAccept,
  appTitle = "Application",
  onPage,
  onOpenFinding,
}: {
  report: PackageRowsReport | null | undefined;
  isLoading: boolean;
  isFetching: boolean;
  error: unknown;
  onRetry: () => void;
  /** The findings address and the filters of this list: a row's details are read with both. */
  path: string;
  params: Record<string, unknown>;
  /** Any filter is on, so an empty list says nothing about the build. */
  filtered: boolean;
  source: SourceStatus | null | undefined;
  projectId: string | undefined;
  canAccept: boolean;
  /** The heading over the application's packages. */
  appTitle?: string | undefined;
  onPage: (side: "app" | "os", page: number) => void;
  onOpenFinding: OpenFinding;
}) {
  const [open, setOpen] = useState<string | null>(null);
  const [accepting, setAccepting] = useState<PackageRow | null>(null);

  if (error) return <ErrorBanner error={error} onRetry={onRetry} />;
  if (isLoading) return <LoadingBlock label="Matching packages" />;
  if (!report) return <EmptyState title="No build yet" hint="Vulnerabilities appear after the first build." />;

  return (
    <>
      {report.checking ? (
        <p className="px-4 py-2 text-xs text-text-muted" role="status">
          The versions to upgrade to are still being checked by the scanners and can still change.
        </p>
      ) : null}
      {report.sections.map((section) => (
        <Section
          key={section.side}
          section={section}
          title={section.side === "app" ? appTitle : `Runtime image${report.distribution ? `: ${report.distribution.release}` : ""}`}
          empty={
            filtered
              ? "Nothing here matches the filters."
              : section.side === "app" && source && !sourceKnown(source.state)
                ? "Nothing was reported for the packages in the image. The project's own lock file was not checked, so this is not the whole answer."
                : "No known vulnerabilities."
          }
          open={open}
          onToggle={(key) => setOpen((k) => (k === key ? null : key))}
          path={path}
          params={params}
          isFetching={isFetching}
          source={section.side === "app" ? source : null}
          onAccept={canAccept && projectId ? setAccepting : undefined}
          onPage={(page) => onPage(section.side, page)}
          onOpenFinding={onOpenFinding}
        />
      ))}
      {accepting && projectId ? (
        <AcceptRowModal row={accepting} projectId={projectId} path={path} params={params} onClose={() => setAccepting(null)} />
      ) : null}
    </>
  );
}

/** One line per package. On a phone two: how bad and how many, then the package and its fix. */
const CELL = "h-10 px-4 py-1 max-md:h-auto max-md:p-0";
const ROW =
  "cursor-pointer border-t border-border-base hover:bg-bg-subtle max-md:grid max-md:grid-cols-[minmax(0,1fr)_auto_auto] max-md:items-center max-md:gap-x-3 max-md:gap-y-1 max-md:px-4 max-md:py-2";

function Section({
  section,
  title,
  empty,
  open,
  onToggle,
  path,
  params,
  isFetching,
  source,
  onAccept,
  onPage,
  onOpenFinding,
}: {
  section: PackageSection;
  title: string;
  empty: string;
  open: string | null;
  onToggle: (key: string) => void;
  path: string;
  params: Record<string, unknown>;
  isFetching: boolean;
  source: SourceStatus | null | undefined;
  onAccept: ((row: PackageRow) => void) | undefined;
  onPage: (page: number) => void;
  onOpenFinding: OpenFinding;
}) {
  const { rows } = section;
  const id = `rows-${section.side}`;
  return (
    <section aria-labelledby={id} className="border-b border-border-base last:border-b-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-bg-subtle px-4 py-2">
        <h3 id={id} className="text-sm font-semibold text-text-base">
          {title}
        </h3>
        <p className="nums text-xs text-text-muted">
          {items(rows.total)}, {findings(section.findings)}
        </p>
        <SourceBadge status={source} />
        {section.findings > 0 ? <SeverityBar counts={section.counts} className="ml-auto max-w-40 max-md:max-w-none" /> : null}
      </div>
      {rows.items.length === 0 ? (
        <p className="px-4 py-3 text-sm text-text-muted">{empty}</p>
      ) : (
        <table className="w-full table-fixed text-left text-sm max-md:block">
          <thead className="max-md:sr-only">
            <tr className="text-xs text-text-muted">
              <th scope="col" className="w-[150px] px-4 py-1.5 font-medium">Severity</th>
              <th scope="col" className="px-4 py-1.5 font-medium">Package</th>
              <th scope="col" className="w-[92px] px-4 py-1.5 font-medium">Findings</th>
              <th scope="col" className="w-[36%] px-4 py-1.5 font-medium">Fix</th>
              <th scope="col" className="w-[64px] px-4 py-1.5"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody className="max-md:block">
            {rows.items.map((row) => (
              <RowLines
                key={row.key}
                row={row}
                // Said only where the name alone does not tell two packages apart.
                group={rows.items.some((r) => r.name === row.name && r.mavenGroup !== row.mavenGroup) ? row.mavenGroup : null}
                isOpen={open === row.key}
                onToggle={() => onToggle(row.key)}
                path={path}
                params={params}
                onAccept={onAccept}
                onOpenFinding={onOpenFinding}
              />
            ))}
          </tbody>
        </table>
      )}
      {rows.totalPages > 1 ? (
        <Pagination page={rows.page} pageSize={rows.pageSize} total={rows.total} totalPages={rows.totalPages} onPageChange={onPage} isFetching={isFetching} />
      ) : null}
    </section>
  );
}

function RowLines({
  row,
  group,
  isOpen,
  onToggle,
  path,
  params,
  onAccept,
  onOpenFinding,
}: {
  row: PackageRow;
  group: string | null;
  isOpen: boolean;
  onToggle: () => void;
  path: string;
  params: Record<string, unknown>;
  onAccept: ((row: PackageRow) => void) | undefined;
  onOpenFinding: OpenFinding;
}) {
  const navigate = useNavigate();
  const each = SEVERITY_ORDER.filter((s) => row.counts[s] > 0)
    .map((s) => `${formatNumber(row.counts[s])} ${s}`)
    .join(", ");
  return (
    <>
      <tr
        className={`${ROW} ${isOpen ? "bg-bg-subtle" : ""}`}
        onClick={(e) => {
          // Selecting text, or using a button or the menu of the row, is not asking for the details.
          const target = e.target as HTMLElement;
          if (!e.currentTarget.contains(target) || target.closest("a,button") || window.getSelection()?.toString()) return;
          onToggle();
        }}
      >
        <td className={`${CELL} max-md:col-start-1 max-md:row-start-1`}>
          <span className="flex items-center gap-1 whitespace-nowrap">
            <SeverityBadge severity={row.highestSeverity} />
            {row.knownExploited > 0 ? <KevBadge /> : null}
          </span>
        </td>
        <td className={`${CELL} max-md:col-start-1 max-md:row-start-2`}>
          <span className="flex min-w-0 items-baseline gap-2">
            <button
              type="button"
              aria-expanded={isOpen}
              onClick={onToggle}
              className="min-w-0 truncate text-left font-medium text-text-base"
              title={row.packageCount > 1 ? `${row.name}: ${row.packages.join(", ")}` : row.mavenGroup ? `${row.mavenGroup}:${row.name}` : row.name}
            >
              {group ? <span className="font-normal text-text-muted">{group}:</span> : null}
              {row.name}
            </button>
            <span className="max-w-[45%] shrink-0 truncate" title={row.version ?? undefined}>
              <Mono>{row.version ?? "version unknown"}</Mono>
            </span>
            {row.fromSource ? <FromSourceBadge /> : null}
            {row.accepted === row.findings ? <Badge>accepted</Badge> : null}
          </span>
        </td>
        <td className={`${CELL} nums max-md:col-start-2 max-md:row-start-1 max-md:text-right max-md:text-xs max-md:text-text-muted`} title={each}>
          {formatNumber(row.findings)}
          <span className="md:hidden">{row.findings === 1 ? " finding" : " findings"}</span>
          <span className="sr-only">: {each}</span>
        </td>
        <td className={`${CELL} max-md:col-span-2 max-md:col-start-2 max-md:row-start-2 max-md:max-w-[52vw]`}>
          <RowFix row={row} />
        </td>
        <td className={`${CELL} text-right max-md:col-start-3 max-md:row-start-1`}>
          <MenuButton
            dots
            ariaLabel={`Actions for ${row.name}`}
            items={[
              ...(onAccept && row.accepted < row.findings ? [{ label: "Accept risk", onSelect: () => onAccept(row) }] : []),
              {
                label: "Find in all projects",
                onSelect: () => void navigate(`/search?name=${encodeURIComponent(row.packages[0] ?? row.name)}&match=exact`),
              },
            ]}
          />
        </td>
      </tr>
      {isOpen ? (
        <tr className="max-md:block">
          <td colSpan={5} className="bg-bg-subtle px-4 pt-1 pb-3 max-md:block">
            <RowDetails row={row} path={path} params={params} onOpenFinding={onOpenFinding} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/** The version to go to, or why there is none. The sentence that goes with it is in the details. */
function RowFix({ row }: { row: PackageRow }) {
  const { target, step } = row;
  if (step.group !== "fixable" || !target.version) {
    const why = step.fixedIn ?? step.title;
    return (
      <span className="block truncate text-text-muted max-md:text-right max-md:text-xs" title={`${why}. ${step.title}.`}>
        {why}
      </span>
    );
  }
  return (
    <span className="flex min-w-0 items-center gap-2 max-md:flex-wrap max-md:justify-end max-md:gap-y-0.5">
      <span className="min-w-0 truncate" title={[step.fixedIn, target.version].filter(Boolean).join(": ")}>
        <span className="sr-only">Fixed in </span>
        <span aria-hidden="true" className="text-text-faint">→ </span>
        <Mono>{target.version}</Mono>
      </span>
      {target.major ? <MajorUpgradeBadge /> : null}
      {target.staysOpen ? (
        <span className="text-xs whitespace-nowrap text-text-muted" title={staysOpenText(target.staysOpen) ?? undefined}>
          {staysOpenShort(target.staysOpen)}
        </span>
      ) : null}
      {row.scannersDiffer ? (
        <span className="text-xs whitespace-nowrap text-text-muted max-md:hidden" title="The scanners name different fixed versions. Open a vulnerability, then Scanner details.">
          scanners differ
        </span>
      ) : null}
    </span>
  );
}

// ---- details ----------------------------------------------------------------------------------------

/** One vulnerability of a row, with every package it is in. */
interface ByAdvisory {
  first: VulnerabilityFinding;
  all: VulnerabilityFinding[];
}
function byAdvisory(list: readonly VulnerabilityFinding[]): ByAdvisory[] {
  const out = new Map<string, ByAdvisory>();
  for (const f of list) {
    const entry = out.get(f.vulnerabilityId);
    if (entry) entry.all.push(f);
    else out.set(f.vulnerabilityId, { first: f, all: [f] });
  }
  return [...out.values()];
}

const NAMES_SHOWN = 12;

/** "Covers busybox and ssl_client, both built from busybox." The names a scanner reports have to be readable here. */
export function coversText(row: Pick<PackageRow, "name" | "packages" | "packageCount" | "step">): string {
  const shown = row.packages.slice(0, row.packageCount > NAMES_SHOWN + 1 ? NAMES_SHOWN : row.packageCount);
  const left = row.packageCount - shown.length;
  const names = left > 0 ? `${shown.join(", ")} and ${formatNumber(left)} more` : `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}`;
  const all = `Covers ${names}, ${row.packageCount === 2 ? "both" : "all"} built from ${row.name}.`;
  return row.step.group === "fixable" ? `${all} A rebuild updates all of them. By hand, update each one.` : all;
}

function RowDetails({
  row,
  path,
  params,
  onOpenFinding,
}: {
  row: PackageRow;
  path: string;
  params: Record<string, unknown>;
  onOpenFinding: OpenFinding;
}) {
  const [page, setPage] = useState(1);
  const { data, isLoading, isFetching, error, refetch } = useRowFindings(path, { ...params, row: row.key, sortBy: "severity", sortDir: "desc", page, pageSize: 50 });
  const more = [
    row.packageCount > 1 ? coversText(row) : null,
    row.mavenGroup ? `Maven group: ${row.mavenGroup}.` : null,
    row.target.newestLine ? `Newest line: ${row.target.newestLine}.` : null,
    row.accepted > 0 ? `${formatNumber(row.accepted)} accepted.` : null,
    row.step.help,
  ].filter(Boolean);
  return (
    <div className="space-y-2">
      <div>
        <p className="text-sm [overflow-wrap:anywhere] text-text-base">
          <span className="font-semibold">{row.step.title}.</span> {row.step.text}
        </p>
        {more.length > 0 ? <p className="mt-0.5 text-xs text-text-muted">{more.join(" ")}</p> : null}
      </div>
      {error ? (
        <ErrorBanner error={error} onRetry={() => void refetch()} />
      ) : isLoading || !data ? (
        <LoadingBlock label="Loading the details" />
      ) : (
        <>
          <ul className="divide-y divide-border-base overflow-hidden rounded-md border border-border-base bg-bg-raised">
            {byAdvisory(data.items).map((v) => (
              <AdvisoryLine key={v.first.vulnerabilityId} {...v} onOpenFinding={onOpenFinding} />
            ))}
          </ul>
          {data.totalPages > 1 ? (
            <Pagination page={data.page} pageSize={data.pageSize} total={data.total} totalPages={data.totalPages} onPageChange={setPage} isFetching={isFetching} />
          ) : null}
        </>
      )}
    </div>
  );
}

/** One line; everything else about it, the scanners' answers included, is in its popup. */
function AdvisoryLine({ first, all, onOpenFinding }: ByAdvisory & { onOpenFinding: OpenFinding }) {
  const fix = first.fixState === "fixed" ? first.fixVersions[0] : undefined;
  const headline = advisoryHeadline(first);
  return (
    <li>
      <button
        type="button"
        onClick={() => onOpenFinding(first, all)}
        title="Show the details"
        className="grid w-full grid-cols-[74px_150px_minmax(0,1fr)_auto] items-center gap-x-3 px-3 py-1 text-left text-xs hover:bg-accent-subtle max-md:grid-cols-[auto_minmax(0,1fr)_auto] max-md:gap-y-0.5 max-md:py-1.5"
      >
        <span className="leading-5">
          <SeverityBadge severity={first.severity} />
        </span>
        <span className="truncate font-mono font-medium text-accent">{shownId(first)}</span>
        <span className="flex min-w-0 items-center gap-1.5 max-md:col-span-3 max-md:row-start-2">
          {first.knownExploited ? <KevBadge /> : null}
          {all.every((f) => f.suppressed) ? <Badge title={first.suppressionReason ?? undefined}>accepted</Badge> : null}
          <span className="truncate text-text-base">{headline}</span>
        </span>
        <span className="nums max-w-[220px] truncate text-right text-text-muted max-md:max-w-[40vw]">
          {[all.length > 1 ? `${all.length} packages` : null, fix ? `fixed in ${fix}` : null].filter(Boolean).join(", ")}
        </span>
      </button>
    </li>
  );
}

// ---- accepting a row ----------------------------------------------------------------------------------

/**
 * Accepting what a row covers, in this project only. One reason, end date and assessment; one accepted
 * risk is stored for each vulnerability and exact package version, so nothing found later is covered.
 */
function AcceptRowModal({
  row,
  projectId,
  path,
  params,
  onClose,
}: {
  row: PackageRow;
  projectId: string;
  path: string;
  params: Record<string, unknown>;
  onClose: () => void;
}) {
  const accept = useAcceptRisks(projectId);
  const [list, setList] = useState<VulnerabilityFinding[] | null>(null);
  const [failed, setFailed] = useState<unknown>(null);
  const [left, setLeft] = useState<ReadonlySet<string>>(new Set());
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  // No default: which of these is true is a claim somebody has to make.
  const [vexStatus, setVexStatus] = useState<VexStatus | "">("");
  const [justification, setJustification] = useState<VexJustification | "">("");

  useEffect(() => {
    let current = true;
    fetchAllPages<VulnerabilityFinding>(path, { ...params, row: row.key, sortBy: "severity", sortDir: "desc" }).then(
      (all) => current && setList(all.rows.filter((f) => !f.suppressed)),
      (err: unknown) => current && setFailed(err),
    );
    return () => {
      current = false;
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const groups = useMemo(() => byAdvisory(list ?? []), [list]);
  const chosen = groups.filter((g) => !left.has(g.first.vulnerabilityId));
  const covered = chosen.reduce((n, g) => n + g.all.length, 0);
  const today = new Date().toISOString().slice(0, 10);
  const needsJustification = vexStatus !== "" && requiresJustification(vexStatus);
  const complete = covered > 0 && reason.trim().length >= 3 && until > today && vexStatus !== "" && (!needsJustification || justification !== "");

  function submit() {
    if (vexStatus === "") return;
    accept.mutate(
      {
        findings: chosen.flatMap((g) => g.all.map((f) => ({ vulnerabilityId: f.vulnerabilityId, componentId: f.componentId }))),
        reason: reason.trim(),
        // The end of the chosen day, in the browser's time zone.
        expiresAt: new Date(`${until}T23:59:59`).toISOString(),
        vexStatus,
        ...(needsJustification && justification !== "" ? { vexJustification: justification } : {}),
      },
      { onSuccess: onClose },
    );
  }

  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={`Accept Risk: ${row.name} ${row.version ?? ""}`.trim()}
      footer={
        <>
          <Button onClick={onClose} disabled={accept.isPending}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!complete || accept.isPending} onClick={submit}>
            {accept.isPending ? "Saving…" : `Accept ${findings(covered)}`}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-xs text-text-muted">
          Only this project, in every environment, and only these exact package versions, until the end date. A vulnerability found later, or a
          new version of the package, is shown again.
        </p>
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-text-base">What it covers</legend>
          {failed ? (
            <FormError error={failed} />
          ) : list === null ? (
            <LoadingBlock label="Loading the vulnerabilities" />
          ) : (
            <ul className="max-h-60 divide-y divide-border-base overflow-y-auto rounded-md border border-border-base">
              {groups.map(({ first, all }) => (
                <li key={first.vulnerabilityId} className="px-3 py-2">
                  <span className="flex flex-wrap items-center gap-2">
                    <Checkbox
                      checked={!left.has(first.vulnerabilityId)}
                      onChange={(on) =>
                        setLeft((prev) => {
                          const next = new Set(prev);
                          if (on) next.delete(first.vulnerabilityId);
                          else next.add(first.vulnerabilityId);
                          return next;
                        })
                      }
                      label={shownId(first)}
                    />
                    <SeverityBadge severity={first.severity} />
                    {first.knownExploited ? <KevBadge /> : null}
                  </span>
                  <span className="mt-0.5 ml-6 block text-xs [overflow-wrap:anywhere] text-text-muted">
                    {all.map((f) => `${f.componentName} ${f.componentVersion ?? ""}`.trim()).join(", ")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </fieldset>
        <FormRow label="Until (required)" htmlFor="accept-row-until">
          <input
            id="accept-row-until"
            type="date"
            min={today}
            value={until}
            onChange={(e) => setUntil(e.target.value)}
            className="h-[34px] w-full rounded-md border border-border-strong bg-bg-raised px-2 text-sm text-text-base"
          />
        </FormRow>
        <FormRow label="Why (required)" htmlFor="accept-row-reason">
          <Textarea id="accept-row-reason" value={reason} onChange={setReason} rows={3} />
        </FormRow>
        <FormRow label="What is being claimed (required)" htmlFor="accept-row-vex" hint={vexStatus === "" ? "Published in the VEX document that goes out with this project's SBOM." : VEX_STATUS_HINTS[vexStatus]}>
          <Select
            id="accept-row-vex"
            value={vexStatus}
            onChange={(v) => {
              setVexStatus(v as VexStatus | "");
              setJustification("");
            }}
            ariaLabel="VEX status"
            options={[{ value: "", label: "Choose…" }, ...vexStatuses.map((v) => ({ value: v, label: VEX_STATUS_LABELS[v] }))]}
          />
        </FormRow>
        {needsJustification ? (
          <FormRow label="Why is it not affected? (required)" htmlFor="accept-row-justification">
            <Select
              id="accept-row-justification"
              value={justification}
              onChange={(v) => setJustification(v as VexJustification | "")}
              ariaLabel="VEX justification"
              options={[{ value: "", label: "Choose…" }, ...vexJustifications.map((j) => ({ value: j, label: VEX_JUSTIFICATION_LABELS[j] }))]}
            />
          </FormRow>
        ) : null}
        <FormError error={accept.error} />
      </div>
    </Modal>
  );
}
