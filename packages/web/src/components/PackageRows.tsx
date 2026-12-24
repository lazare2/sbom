import { Fragment, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import {
  FINDING_SHOW_HELP,
  FINDING_SHOW_LABELS,
  findingShows,
  requiresJustification,
  shownId,
  sourceKnown,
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
  type VulnSeverity,
} from "@sbom/shared";
import { advisoryHeadline } from "../lib/advisory.ts";
import { formatNumber } from "../lib/format.ts";
import { useAcceptRisks } from "../lib/mutations.ts";
import { useRowFindings } from "../lib/queries.ts";
import { fetchAllPages } from "./ExportTable.tsx";
import { describeSource, MajorUpgradeBadge } from "./ScannerSources.tsx";
import { KevBadge, SEVERITY_ORDER, SEVERITY_TEXT, SeverityBadge, useShownSeverities } from "./Severity.tsx";
import { FromSourceBadge, SourceNotes, SourceText } from "./SourcePackages.tsx";
import { Badge, Button, Checkbox, EmptyState, ErrorBanner, FormError, FormRow, LoadingBlock, Modal, Mono, Pagination, Select, Textarea } from "./ui.tsx";

/**
 * The findings of a build by package: one row is one package and one next step.
 *
 * Its own table rather than `Table` from ui.tsx: rows here are sentences that must wrap, a row opens
 * under itself, and on a phone each row becomes a card instead of a table to push sideways.
 */

const items = (n: number) => `${formatNumber(n)} ${n === 1 ? "item" : "items"}`;
const findings = (n: number) => `${formatNumber(n)} ${n === 1 ? "finding" : "findings"}`;

// ---- above the table ----------------------------------------------------------------------------

/** What can be done, with how many findings each. The two sides stay two numbers. */
export function ShowFilters({
  shows,
  scope,
  value,
  onChange,
}: {
  shows: PackageRowsReport["shows"] | undefined;
  scope: "app" | "os" | "all";
  value: FindingShow;
  onChange: (show: FindingShow) => void;
}) {
  return (
    <div role="group" aria-label="What can be done" className="flex flex-wrap gap-1.5">
      {findingShows.map((show) => {
        const app = shows?.app[show] ?? 0;
        const os = shows?.os[show] ?? 0;
        if (show === "waiting" && app + os === 0 && value !== show) return null;
        const both = `Application ${formatNumber(app)}, Runtime image ${formatNumber(os)}`;
        const on = value === show;
        return (
          <button
            key={show}
            type="button"
            aria-pressed={on}
            title={`${FINDING_SHOW_HELP[show]}.${scope === "all" && shows ? `\n${both}` : ""}`}
            onClick={() => onChange(show)}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
              on ? "border-accent bg-accent-subtle text-accent" : "border-border-strong bg-bg-raised text-text-muted hover:text-text-base"
            }`}
          >
            {FINDING_SHOW_LABELS[show]}
            {shows ? (
              scope === "all" ? (
                <span className="nums font-normal">
                  <span className="max-lg:hidden">{`Application ${formatNumber(app)} · Runtime image ${formatNumber(os)}`}</span>
                  <span className="lg:hidden" aria-hidden="true">{`${formatNumber(app)} · ${formatNumber(os)}`}</span>
                  <span className="sr-only lg:hidden">{both}</span>
                </span>
              ) : (
                <span className="nums font-normal">{formatNumber(scope === "app" ? app : os)}</span>
              )
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

/** Shown whenever the project's own packages were not checked, so a short list is not read as a clean one. */
export function SourceStateLine({ status }: { status: SourceStatus | null | undefined }) {
  if (!status || sourceKnown(status.state)) return null;
  return (
    <p className="border-b border-border-base px-4 py-2 text-xs text-text-muted" role="status">
      <SourceText status={status} />. Vulnerabilities in packages that only the project&apos;s lock file lists are missing here.
      <SourceNotes status={status} />
    </p>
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
  onPage: (side: "app" | "os", page: number) => void;
  onOpenFinding: (finding: VulnerabilityFinding) => void;
}) {
  const [open, setOpen] = useState<string | null>(null);
  const [accepting, setAccepting] = useState<PackageRow | null>(null);

  if (error) return <ErrorBanner error={error} onRetry={onRetry} />;
  if (isLoading) return <LoadingBlock label="Matching packages" />;
  if (!report) return <EmptyState title="No build yet" hint="Vulnerabilities appear after the first build." />;

  return (
    <>
      {report.checking ? (
        <p className="px-4 pt-3 text-xs text-text-muted" role="status">
          The versions to upgrade to are still being checked by the scanners and can still change.
        </p>
      ) : null}
      {report.sections.map((section) => (
        <Section
          key={section.side}
          section={section}
          title={section.side === "app" ? "Application" : `Runtime image${report.distribution ? `: ${report.distribution.release}` : ""}`}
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

const CELL = "px-4 py-3 align-top max-md:block max-md:px-0 max-md:py-0";

function Section({
  section,
  title,
  empty,
  open,
  onToggle,
  path,
  params,
  isFetching,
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
  onAccept: ((row: PackageRow) => void) | undefined;
  onPage: (page: number) => void;
  onOpenFinding: (finding: VulnerabilityFinding) => void;
}) {
  const { rows } = section;
  const id = `rows-${section.side}`;
  return (
    <section aria-labelledby={id} className="border-b border-border-base last:border-b-0">
      <div className="flex flex-wrap items-baseline justify-between gap-2 bg-bg-subtle px-4 py-2">
        <h3 id={id} className="text-sm font-semibold text-text-base">
          {title}
        </h3>
        <p className="nums text-xs text-text-muted">
          {items(rows.total)}, {findings(section.findings)}
        </p>
      </div>
      {rows.items.length === 0 ? (
        <p className="px-4 py-5 text-sm text-text-muted">{empty}</p>
      ) : (
        <table className="w-full table-fixed text-left text-sm max-md:block">
          <thead className="max-md:sr-only">
            <tr className="text-xs text-text-muted">
              <th scope="col" className="w-[130px] px-4 py-2 font-medium">Severity</th>
              <th scope="col" className="px-4 py-2 font-medium">Package</th>
              <th scope="col" className="w-[21%] px-4 py-2 font-medium">Fixed In</th>
              <th scope="col" className="w-[33%] px-4 py-2 font-medium">What to Do</th>
              <th scope="col" className="w-[118px] px-4 py-2"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody className="max-md:block">
            {rows.items.map((row) => {
              const isOpen = open === row.key;
              return (
                <Fragment key={row.key}>
                  <tr
                    className="cursor-pointer border-t border-border-base hover:bg-bg-subtle max-md:grid max-md:gap-2 max-md:px-4 max-md:py-3"
                    onClick={(e) => {
                      // Selecting text, or using a button in the row, is not asking for the details.
                      if ((e.target as HTMLElement).closest("a,button") || window.getSelection()?.toString()) return;
                      onToggle(row.key);
                    }}
                  >
                    <td className={CELL}>
                      <RowSeverity row={row} />
                    </td>
                    <td className={CELL}>
                      <RowPackage row={row} />
                    </td>
                    <td className={CELL}>
                      <RowFix row={row} />
                    </td>
                    <td className={CELL}>
                      <p className="font-semibold text-text-base" title={row.step.help ?? undefined}>
                        {row.step.title}
                      </p>
                      <p className="mt-0.5 text-xs [overflow-wrap:anywhere] text-text-muted">{row.step.text}</p>
                    </td>
                    <td className={`${CELL} text-right max-md:text-left`}>
                      <span className="flex flex-col items-end gap-1 max-md:flex-row max-md:items-center">
                        <Button size="sm" onClick={() => onToggle(row.key)} expanded={isOpen}>
                          {isOpen ? "Hide" : "Details"}
                        </Button>
                        {onAccept && row.accepted < row.findings ? (
                          <Button size="sm" variant="ghost" onClick={() => onAccept(row)}>
                            Accept risk
                          </Button>
                        ) : null}
                      </span>
                    </td>
                  </tr>
                  {isOpen ? (
                    <tr className="max-md:block">
                      <td colSpan={5} className="bg-bg-subtle px-4 py-3 max-md:block">
                        <RowDetails row={row} path={path} params={params} onOpenFinding={onOpenFinding} />
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
      {rows.totalPages > 1 ? (
        <Pagination page={rows.page} pageSize={rows.pageSize} total={rows.total} totalPages={rows.totalPages} onPageChange={onPage} isFetching={isFetching} />
      ) : null}
    </section>
  );
}

function RowSeverity({ row }: { row: PackageRow }) {
  const shown = useShownSeverities();
  // The highest is always said, also when the administrator's columns leave it out.
  const counted = SEVERITY_ORDER.filter((s) => row.counts[s] > 0 && (s === row.highestSeverity || (shown as readonly VulnSeverity[]).includes(s)));
  return (
    <span className="flex flex-col items-start gap-1 max-md:flex-row max-md:flex-wrap max-md:items-center">
      <span className="flex flex-wrap items-center gap-1">
        <SeverityBadge severity={row.highestSeverity} />
        {row.knownExploited > 0 ? <KevBadge /> : null}
      </span>
      {row.findings > 1 ? (
        <span className="nums text-xs text-text-muted">
          {counted.map((s, i) => (
            <Fragment key={s}>
              {i > 0 ? ", " : ""}
              <span className={`whitespace-nowrap ${s in SEVERITY_TEXT ? SEVERITY_TEXT[s as keyof typeof SEVERITY_TEXT] : ""}`}>
                {formatNumber(row.counts[s])} {s}
              </span>
            </Fragment>
          ))}
        </span>
      ) : null}
    </span>
  );
}

/** "1 vulnerability in 7 packages". */
function coverage(row: PackageRow): string {
  const vulnerabilities = `${formatNumber(row.vulnerabilities)} ${row.vulnerabilities === 1 ? "vulnerability" : "vulnerabilities"}`;
  if (row.packageCount > 1) return `${vulnerabilities} in ${formatNumber(row.packageCount)} packages`;
  // Built from a source of another name: the name a scanner reports has to be readable here.
  const only = row.packages[0];
  return only && only.toLowerCase() !== row.name.toLowerCase() ? `${vulnerabilities} in ${only}` : vulnerabilities;
}

function RowPackage({ row }: { row: PackageRow }) {
  return (
    <>
      <p className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 [overflow-wrap:anywhere]">
        <span className="font-medium text-text-base">{row.name}</span>
        <Mono>{row.version ?? "version unknown"}</Mono>
        {row.fromSource ? <FromSourceBadge /> : null}
      </p>
      <p className="mt-0.5 text-xs text-text-muted" title={row.packageCount > 1 ? row.packages.join(", ") : undefined}>
        {coverage(row)}
        {row.accepted > 0 ? `, ${formatNumber(row.accepted)} accepted` : ""}
      </p>
    </>
  );
}

function RowFix({ row }: { row: PackageRow }) {
  const { target, step } = row;
  if (step.group !== "fixable" || !target.version) {
    return <span className={step.group === "decision" ? "text-text-base" : "text-text-muted"}>{step.fixedIn}</span>;
  }
  return (
    <span className="flex flex-col items-start gap-1">
      {step.fixedIn ? <span className="text-xs text-text-muted">{step.fixedIn}</span> : null}
      <span className="[overflow-wrap:anywhere]">
        <Mono>{target.version}</Mono>
      </span>
      {target.major ? <MajorUpgradeBadge /> : null}
      {target.newestLine ? (
        <span className="text-xs text-text-muted">
          newest line: <Mono>{target.newestLine}</Mono>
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

function RowDetails({
  row,
  path,
  params,
  onOpenFinding,
}: {
  row: PackageRow;
  path: string;
  params: Record<string, unknown>;
  onOpenFinding: (finding: VulnerabilityFinding) => void;
}) {
  const [page, setPage] = useState(1);
  const { data, isLoading, isFetching, error, refetch } = useRowFindings(path, { ...params, row: row.key, sortBy: "severity", sortDir: "desc", page, pageSize: 50 });
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (isLoading || !data) return <LoadingBlock label="Loading the details" />;
  return (
    <div className="space-y-3">
      {/*
        The place for two answers there is no source for yet: the version the original project fixed it
        in, and the distribution's reason for not fixing it. Neither may be guessed.
      */}
      {row.step.help ? <p className="text-xs text-text-muted">{row.step.help}</p> : null}
      <ul className="divide-y divide-border-base rounded-md border border-border-base bg-bg-raised">
        {byAdvisory(data.items).map((v) => (
          <AdvisoryLine key={v.first.vulnerabilityId} {...v} onOpenFinding={onOpenFinding} />
        ))}
      </ul>
      {data.totalPages > 1 ? (
        <Pagination page={data.page} pageSize={data.pageSize} total={data.total} totalPages={data.totalPages} onPageChange={setPage} isFetching={isFetching} />
      ) : null}
    </div>
  );
}

function AdvisoryLine({ first, all, onOpenFinding }: ByAdvisory & { onOpenFinding: (finding: VulnerabilityFinding) => void }) {
  const [everyName, setEveryName] = useState(false);
  const headline = advisoryHeadline(first);
  const said = [...new Set(all.flatMap((f) => f.sources.map(describeSource)))];
  const names = everyName ? all : all.slice(0, NAMES_SHOWN);
  const places = [...new Set(all.flatMap((f) => f.location.paths ?? []))];
  const lockFiles = [...new Set(all.flatMap((f) => f.location.lockFiles ?? []))];
  const line = (label: string, value: React.ReactNode) => (
    <div className="grid grid-cols-[88px_minmax(0,1fr)] gap-2 max-sm:grid-cols-1 max-sm:gap-0">
      <dt className="text-text-faint">{label}</dt>
      <dd className="[overflow-wrap:anywhere] text-text-muted">{value}</dd>
    </div>
  );
  return (
    <li className="space-y-1.5 px-3 py-2.5">
      <p className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={first.severity} />
        <Link to={`/vulnerabilities/${encodeURIComponent(first.vulnerabilityId)}`} className="font-mono text-xs font-medium text-accent hover:underline" title="This vulnerability across every project">
          {shownId(first)}
        </Link>
        {first.knownExploited ? <KevBadge /> : null}
        {all.every((f) => f.suppressed) ? <Badge title={first.suppressionReason ?? undefined}>accepted</Badge> : null}
        {first.cvssBaseScore !== null ? <span className="nums text-xs text-text-muted">CVSS {first.cvssBaseScore.toFixed(1)}</span> : null}
      </p>
      {headline ? <p className="line-clamp-2 text-xs text-text-base">{headline}</p> : null}
      <dl className="space-y-0.5 text-xs">
        {line(
          all.length === 1 ? "Package" : "Packages",
          <span className="flex flex-wrap gap-x-3 gap-y-0.5">
            {names.map((f) => (
              <button key={f.componentId} type="button" className="text-left text-accent hover:underline" onClick={() => onOpenFinding(f)} title="Everything known about it here">
                {f.componentName} {f.componentVersion ?? ""}
              </button>
            ))}
            {names.length < all.length ? (
              <button type="button" className="text-text-muted underline" onClick={() => setEveryName(true)}>
                {all.length - names.length} more
              </button>
            ) : null}
          </span>,
        )}
        {line("Scanners", said.length > 0 ? said.map((s) => <span key={s} className="block">{s}</span>) : "-")}
        {first.mentionedVersion ? line("Mentioned", `The description mentions ${first.mentionedVersion}. Not confirmed by a scanner.`) : null}
        {places.length > 0 ? line("Where", <PathList paths={places} />) : null}
        {lockFiles.length > 0 ? line("Lock file", lockFiles.join(", ")) : null}
      </dl>
    </li>
  );
}

function PathList({ paths }: { paths: string[] }) {
  return (
    <>
      {paths.slice(0, 3).map((p) => (
        <span key={p} className="block font-mono text-[11px]">{p}</span>
      ))}
      {paths.length > 3 ? <span className="text-text-faint">and {paths.length - 3} more</span> : null}
    </>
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
