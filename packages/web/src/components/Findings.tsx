import { describeAvailability, describeFixDetails, FIX_ANSWER_LABELS, otherIds, shownId, stepInWords } from "@sbom/shared";
import { useCallback, useContext, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { AdvisoryId } from "./AdvisoryId.tsx";
import { Link } from "react-router";
import type { FindingShow, PackageRowsReport, Paginated, SortDirection, SourceStatus, VulnBreakdown, VulnerabilityFinding, VulnSeverity } from "@sbom/shared";
import {
  VULN_SCANNER_LABELS,
  isBaseImagePackage,
  findingSort,
  findingShows,
  vulnSeverities,
  requiresJustification,
  vexJustifications,
  vexStatuses,
  VEX_JUSTIFICATION_LABELS,
  VEX_STATUS_HINTS,
  VEX_STATUS_LABELS,
  type VexJustification,
  type VexStatus,
} from "@sbom/shared";
import { useServerSort, type SortControl } from "../lib/useSort.ts";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useAcceptRisk, useCreateSuppression } from "../lib/mutations.ts";
import { useRoleName } from "../lib/queries.ts";
import { formatNumber } from "../lib/format.ts";
import { ComponentLocationCell } from "./ComponentLocationCell.tsx";
import { FromSourceBadge, LockFilesOnly } from "./SourcePackages.tsx";
import { advisoryHeadline } from "../lib/advisory.ts";
import { describeSource, FixCell, FoundBy } from "./ScannerSources.tsx";
import { PackageRowsTable, showOptions, SourceBadge } from "./PackageRows.tsx";
import { useFindingsList, usePackageRows } from "../lib/queries.ts";
import { readBool, readEnum, readNumber } from "../lib/useUrlState.ts";
import { ExportTableButton, exportList, fetchAllPages, locationColumns, type ExportColumn } from "./ExportTable.tsx";
import { ATTACK_VECTOR_OPTIONS, AttackVectorBadge, attackVectorOptionLabel, exportAttackVector } from "./AttackVector.tsx";
import type { AttackVectorFilter } from "@sbom/shared";
import { KevBadge, SEVERITY_ORDER, SeverityBadge, SeverityBar } from "./Severity.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  EcosystemBadge,
  EmptyState,
  ErrorBanner,
  FilterButton,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
  Mono,
  Pagination,
  Select,
  Table,
  TableWrap,
  Td,
  Textarea,
  Th,
  Tr,
} from "./ui.tsx";

/**
 * Findings presentation, shared by the project view and the per-scan view.
 *
 * Extracted so those two cannot drift: they answer the same question about different
 * scopes, and a finding that rendered differently depending on which page you reached it
 * from would undermine both.
 */

export interface FindingsFilters {
  scope: "app" | "os" | "all";
  severity: VulnSeverity | "";
  fixable: boolean;
  knownExploited: boolean;
  /** Where an attacker has to be, from the CVSS vector; empty for any. */
  attackVector: AttackVectorFilter | "";
  /** Only findings needing neither a sign-in nor anybody's action. */
  noPrerequisites: boolean;
  includeSuppressed: boolean;
  sortBy: (typeof findingSort)["fields"][number];
  sortDir: SortDirection;
  page: number;
  /** What can be done about it: the filters above the table. */
  show: FindingShow;
  /** The runtime image's page in the table by package; `page` is the application's. */
  imagePage: number;
}

/*
  Opens on everything. It used to open on application dependencies alone, which left the
  reader looking at a short list with no sign that the runtime image -- usually most of the
  findings -- had been filtered out before they arrived. Starting from the whole picture and
  narrowing is the order people actually read in; the split is one click away, and the
  breakdown tiles above keep the two halves apart regardless.
*/
export const DEFAULT_FINDINGS_FILTERS: FindingsFilters = {
  scope: "all",
  sortBy: findingSort.defaultField,
  sortDir: findingSort.defaultDirection,
  severity: "",
  fixable: false,
  knownExploited: false,
  attackVector: "",
  noPrerequisites: false,
  includeSuppressed: false,
  page: 1,
  show: "all",
  imagePage: 1,
};

/** By package, or every finding in a flat list. */
export type FindingsView = "packages" | "findings";
const VIEW_KEY = "sbom.findings-view";
function rememberedView(): FindingsView {
  try {
    return window.localStorage.getItem(VIEW_KEY) === "findings" ? "findings" : "packages";
  } catch {
    return "packages";
  }
}

/** The addresses' names for the filters. Their own prefix: the pages keep other tables' state there too. */
const PREFIX = "v-";

/**
 * The filters and the view, kept in the address so a filtered list can be sent to somebody. The view a
 * person chose last is remembered on their computer; an address that names one wins.
 */
export function useFindingsFilters(): {
  filters: FindingsFilters;
  onChange: (patch: Partial<FindingsFilters>) => void;
  view: FindingsView;
  setView: (view: FindingsView) => void;
} {
  const [params, setParams] = useSearchParams();
  const filters = useMemo((): FindingsFilters => {
    const d = DEFAULT_FINDINGS_FILTERS;
    const k = (name: keyof FindingsFilters) => PREFIX + name;
    return {
      scope: readEnum(params, k("scope"), ["app", "os", "all"] as const, d.scope),
      severity: readEnum(params, k("severity"), ["", ...vulnSeverities] as const, ""),
      fixable: readBool(params, k("fixable")),
      knownExploited: readBool(params, k("knownExploited")),
      attackVector: readEnum(params, k("attackVector"), ["", ...ATTACK_VECTOR_OPTIONS] as const, ""),
      noPrerequisites: readBool(params, k("noPrerequisites")),
      includeSuppressed: readBool(params, k("includeSuppressed")),
      sortBy: readEnum(params, k("sortBy"), findingSort.fields, d.sortBy),
      sortDir: readEnum(params, k("sortDir"), ["asc", "desc"] as const, d.sortDir),
      page: readNumber(params, k("page"), 1),
      show: readEnum(params, k("show"), findingShows, "all"),
      imagePage: readNumber(params, k("imagePage"), 1),
    };
  }, [params]);

  const write = useCallback(
    (patch: Record<string, unknown>, defaults: Record<string, unknown>) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          for (const [name, value] of Object.entries(patch)) {
            if (value === defaults[name] || value === "" || value === undefined) next.delete(PREFIX + name);
            else next.set(PREFIX + name, String(value));
          }
          return next;
        },
        { replace: true },
      ),
    [setParams],
  );
  const onChange = useCallback(
    // Every change that is not a page change starts both sides again at their first page.
    (patch: Partial<FindingsFilters>) => write("imagePage" in patch ? patch : "page" in patch && Object.keys(patch).length === 1 ? patch : { ...patch, page: 1, imagePage: 1 }, { ...DEFAULT_FINDINGS_FILTERS }),
    [write],
  );
  const named = params.get(`${PREFIX}view`);
  const view: FindingsView = named === "findings" || named === "packages" ? named : rememberedView();
  const setView = useCallback(
    (next: FindingsView) => {
      try {
        window.localStorage.setItem(VIEW_KEY, next);
      } catch {
        // Not remembered in a private window: the address still carries it.
      }
      write({ view: next, page: 1, imagePage: 1 }, { page: 1, imagePage: 1 });
    },
    [write],
  );
  return { filters, onChange, view, setView };
}

/**
 * Severity totals, split app vs base image.
 *
 * The two bars are never added together. On a real container image base-image packages
 * account for roughly 99% of findings, so one combined bar would be a picture of the base
 * image with the application's own dependencies invisible inside it.
 */
export function BreakdownTiles({ breakdown, source }: { breakdown: VulnBreakdown; source: SourceStatus | null | undefined }) {
  const sides = [
    { label: "Application", counts: breakdown.app, kev: breakdown.appKnownExploited, note: `${formatNumber(breakdown.appFixable)} with a fix`, status: source },
    { label: "Runtime image", counts: breakdown.os, kev: 0, note: null, status: null },
  ].map((side) => ({ ...side, total: SEVERITY_ORDER.reduce((n, k) => n + side.counts[k], 0) }));
  const scale = Math.max(...sides.map((side) => side.total), 1);
  return (
    <div className="grid gap-x-8 gap-y-2 border-b border-border-base bg-bg-subtle px-4 py-2 lg:grid-cols-2">
      {sides.map((side) => (
        <div key={side.label} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-muted">
          <p className="text-sm font-semibold text-text-base">{side.label}</p>
          <p className="nums">
            {formatNumber(side.total)} {side.total === 1 ? "finding" : "findings"}
            {side.note ? `, ${side.note}` : ""}
            {side.kev > 0 ? <span className="font-medium text-danger">, {formatNumber(side.kev)} KEV</span> : null}
          </p>
          <SourceBadge status={side.status} />
          <SeverityBar counts={side.counts} total={scale} className="ml-auto max-w-40 max-md:max-w-none" />
        </div>
      ))}
    </div>
  );
}

/** Said wherever a build's figures are shown while they can still grow. Nothing when all is checked. */
function StillChecking({ breakdown }: { breakdown: VulnBreakdown }) {
  const { notChecked, waitingForXray } = breakdown;
  if (notChecked === 0 && waitingForXray === 0) return null;
  const packages = (n: number) => `${formatNumber(n)} ${n === 1 ? "package" : "packages"}`;
  return (
    <p className="px-4 py-2 text-xs text-text-muted" role="status">
      {notChecked > 0 ? `${packages(notChecked)} of this build not checked yet, so these figures can still grow. ` : null}
      {waitingForXray > 0 ? `Xray is still checking ${packages(waitingForXray)}; the other scanners' results are below.` : null}
    </p>
  );
}

/** The scope choices, shared with the recommendations view so the two read alike. */
export const FINDINGS_SCOPE_OPTIONS: Array<{ value: FindingsFilters["scope"]; label: string }> = [
  { value: "all", label: "Show all" },
  { value: "app", label: "Application" },
  { value: "os", label: "Runtime image" },
];

function FindingsFilterBar({
  filters,
  shows,
  onChange,
  oneSide = false,
}: {
  filters: FindingsFilters;
  shows: PackageRowsReport["shows"] | undefined;
  onChange: (patch: Partial<FindingsFilters>) => void;
  oneSide?: boolean | undefined;
}) {
  return (
    <>
      <Select value={filters.show} onChange={(show) => onChange({ show })} ariaLabel="What can be done" options={showOptions(shows, filters.scope, filters.show)} />
      <FindingsFiltersButton filters={filters} onChange={onChange} oneSide={oneSide} />
    </>
  );
}

/** How many of the filters behind the Filters button differ from their defaults, the choice of a side left out. */
function activeFilterCount(f: FindingsFilters): number {
  return [f.severity !== "", f.fixable, f.knownExploited, f.attackVector !== "", f.noPrerequisites, f.includeSuppressed].filter(
    Boolean,
  ).length;
}

/**
 * Every narrowing filter behind one button, so the header stays one line high. The button
 * shows how many are on, so a filtered list never looks like the whole list.
 */
function FindingsFiltersButton({
  filters,
  onChange,
  oneSide = false,
}: {
  filters: FindingsFilters;
  onChange: (patch: Partial<FindingsFilters>) => void;
  oneSide?: boolean;
}) {
  return (
    <FilterButton
      label="Vulnerability filters"
      active={activeFilterCount(filters) + Number(filters.scope !== "all" && !oneSide)}
      onClear={() =>
        onChange({
          scope: "all",
          severity: "",
          attackVector: "",
          fixable: false,
          knownExploited: false,
          noPrerequisites: false,
          includeSuppressed: false,
          page: 1,
        })
      }
    >
      {oneSide ? null : (
        <label className="block space-y-1 text-xs text-text-muted">
          <span>Packages of</span>
          <Select
            value={filters.scope}
            onChange={(scope) => onChange({ scope: scope as FindingsFilters["scope"], page: 1 })}
            ariaLabel="Package scope"
            options={FINDINGS_SCOPE_OPTIONS}
          />
        </label>
      )}
      <label className="block space-y-1 text-xs text-text-muted">
        <span>Severity</span>
        <Select
          value={filters.severity}
          onChange={(severity) => onChange({ severity: severity as VulnSeverity | "", page: 1 })}
          ariaLabel="Minimum severity"
          options={[
            { value: "", label: "Any severity" },
            ...SEVERITY_ORDER.map((s) => ({ value: s, label: s[0]!.toUpperCase() + s.slice(1) })),
          ]}
        />
      </label>
      <label className="block space-y-1 text-xs text-text-muted">
        <span>Attack from</span>
        <Select
          value={filters.attackVector}
          onChange={(attackVector) => onChange({ attackVector: attackVector as AttackVectorFilter | "", page: 1 })}
          ariaLabel="Attack from"
          options={[
            { value: "", label: "Anywhere" },
            ...ATTACK_VECTOR_OPTIONS.map((v) => ({ value: v, label: attackVectorOptionLabel(v) })),
          ]}
        />
      </label>
      <div className="flex flex-col gap-2 border-t border-border-base pt-3">
        <Checkbox checked={filters.fixable} onChange={(fixable) => onChange({ fixable, page: 1 })} label="Fix available" />
        <Checkbox
          checked={filters.knownExploited}
          onChange={(knownExploited) => onChange({ knownExploited, page: 1 })}
          label="KEV (known exploited)"
        />
        <Checkbox
          checked={filters.noPrerequisites}
          onChange={(noPrerequisites) => onChange({ noPrerequisites, page: 1 })}
          label="No sign-in or user action needed"
        />
        <Checkbox
          checked={filters.includeSuppressed}
          onChange={(includeSuppressed) => onChange({ includeSuppressed, page: 1 })}
          label="Show accepted risks"
        />
      </div>
    </FilterButton>
  );
}

/** Turns filter state into the query the API expects, dropping defaults. */
export function findingsParams(filters: FindingsFilters, pageSize = 50): Record<string, unknown> {
  return {
    show: filters.show === "all" ? undefined : filters.show,
    scope: filters.scope,
    severity: filters.severity || undefined,
    fixable: filters.fixable ? "true" : undefined,
    knownExploited: filters.knownExploited ? "true" : undefined,
    attackVector: filters.attackVector || undefined,
    noPrerequisites: filters.noPrerequisites ? "true" : undefined,
    includeSuppressed: filters.includeSuppressed ? "true" : undefined,
    sortBy: filters.sortBy,
    sortDir: filters.sortDir,
    page: filters.page,
    pageSize,
  };
}

/** "Application" or "Runtime image": the same split as the tiles and the scope filter. */
function sideOf(f: VulnerabilityFinding): string {
  return isBaseImagePackage(f.kind, f.ecosystem) ? "Runtime image" : "Application";
}

function advisoryPath(f: VulnerabilityFinding): string {
  return `/vulnerabilities/${encodeURIComponent(f.vulnerabilityId)}`;
}

/** The link to the advisory's own page, across every project. That page knows nothing of a repository without one. */
function MoreInfoLink({ finding }: { finding: VulnerabilityFinding }) {
  if (useContext(LockFilesOnly)) return null;
  return (
    <Link
      to={advisoryPath(finding)}
      onClick={(e) => e.stopPropagation()}
      className="inline-flex h-7 items-center rounded-md px-2 text-xs font-medium whitespace-nowrap text-accent hover:bg-bg-subtle"
      title={`${shownId(finding)} across every project`}
    >
      More info →
    </Link>
  );
}

/**
 * One line per finding. The whole row, the advisory id included, opens the details for this
 * project; "More info" is the one way to the advisory's page across all projects.
 */
export function FindingsTable({
  data,
  isLoading,
  isFetching,
  projectId,
  onPageChange,
  sort,
  canAcceptRisk,
  neverAccept = false,
}: {
  data: Paginated<VulnerabilityFinding> | undefined;
  isLoading: boolean;
  isFetching?: boolean;
  /** Scopes an "accept risk" action to one project when set. */
  projectId?: string;
  onPageChange: (page: number) => void;
  /** Omit for a table rendered without sortable headers. */
  sort?: SortControl<(typeof findingSort)["fields"][number]>;
  /** The caller leads a squad of this project: "Accept risk" for this project only. */
  canAcceptRisk?: boolean;
  /** No "Accept risk" for anyone: an accepted risk belongs to projects, and this list to none. */
  neverAccept?: boolean;
}) {
  const { isAdmin } = useAuth();
  // Administrators keep their wider option; a team lead gets the project-only one.
  const leadOnly = !isAdmin && canAcceptRisk === true && projectId !== undefined;
  const showAccept = !neverAccept && (isAdmin || leadOnly);
  const [accepting, setAccepting] = useState<VulnerabilityFinding | null>(null);
  const [viewing, setViewing] = useState<VulnerabilityFinding | null>(null);
  const on = (field: (typeof findingSort)["fields"][number]) => (sort ? () => sort.toggle(field) : undefined);
  const at = (field: (typeof findingSort)["fields"][number]) => (sort ? sort.stateOf(field) : undefined);

  if (isLoading) return <LoadingBlock label="Matching packages" />;
  if (!data || data.items.length === 0) {
    return (
      <EmptyState
        title="No findings"
        hint="These packages were matched against the vulnerability database and nothing was reported against them. Widen the scope or clear the filters to see more."
      />
    );
  }

  return (
    <>
      <TableWrap>
        <Table>
          <thead>
            <tr>
              <Th onSort={on("severity")} sorted={at("severity")} width="105px">
                Severity
              </Th>
              <Th onSort={on("vulnerability")} sorted={at("vulnerability")} width="190px">
                Advisory
              </Th>
              <Th onSort={on("package")} sorted={at("package")}>
                Package
              </Th>
              {/* Sorts on whether a fix exists - see findingOrderBy for why not the version. */}
              <Th onSort={on("fixVersion")} sorted={at("fixVersion")} width="150px">
                Fixed In
              </Th>
              <Th width={showAccept ? "220px" : "110px"} />
            </tr>
          </thead>
          <tbody>
            {data.items.map((finding) => (
              <Tr
                key={`${finding.componentId}-${finding.vulnerabilityId}`}
                onClick={() => setViewing(finding)}
                title="Show the details"
              >
                <Td>
                  <span className={finding.suppressed ? "opacity-50" : undefined}>
                    <SeverityBadge severity={finding.severity} />
                  </span>
                </Td>
                <Td>
                  <span className="flex flex-wrap items-center gap-1.5">
                    <AdvisoryId id={finding.vulnerabilityId} aliases={finding.aliases} link={false} />
                    {finding.knownExploited ? (
                      <KevBadge />
                    ) : null}
                    {finding.suppressed ? (
                      <Badge tone="neutral" title={finding.suppressionReason ?? undefined}>
                        accepted
                      </Badge>
                    ) : null}
                  </span>
                </Td>
                <Td>
                  <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <span className="font-medium text-text-base">{finding.componentName}</span>
                    <Mono>{finding.componentVersion ?? "unknown"}</Mono>
                    <span className="text-[11px] text-text-faint">{sideOf(finding)}</span>
                    {finding.location.seenIn === "source" ? <FromSourceBadge /> : null}
                  </span>
                </Td>
                <Td>
                  <FixCell
                    fixState={finding.fixState}
                    fixVersions={finding.fixVersions}
                    installed={finding.componentVersion}
                    sources={finding.sources}
                    step={finding.nextStep}
                  />
                </Td>
                <Td align="right">
                  <span className="inline-flex items-center justify-end gap-1">
                    {showAccept && !finding.suppressed ? (
                      <span onClick={(e) => e.stopPropagation()}>
                        <Button size="sm" variant="ghost" onClick={() => setAccepting(finding)}>
                          Accept risk
                        </Button>
                      </span>
                    ) : null}
                    <MoreInfoLink finding={finding} />
                  </span>
                </Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      </TableWrap>
      <Pagination
        page={data.page}
        pageSize={data.pageSize}
        total={data.total}
        totalPages={data.totalPages}
        onPageChange={onPageChange}
        isFetching={isFetching}
      />
      <FindingDetailModal
        finding={viewing}
        canAccept={showAccept}
        onClose={() => setViewing(null)}
        onAccept={(f) => {
          setViewing(null);
          setAccepting(f);
        }}
      />
      {leadOnly ? (
        <LeadAcceptRiskModal finding={accepting} projectId={projectId!} onClose={() => setAccepting(null)} />
      ) : (
        <AcceptRiskModal finding={accepting} projectId={projectId} onClose={() => setAccepting(null)} />
      )}
    </>
  );
}

/** One finding in this project: what it is, where the package sits, how to fix it. */
function FindingDetailModal({
  finding,
  all = [],
  onPick,
  canAccept,
  onClose,
  onAccept,
}: {
  finding: VulnerabilityFinding | null;
  /** The same vulnerability in other packages built from one source, to change between them. */
  all?: VulnerabilityFinding[];
  onPick?: (finding: VulnerabilityFinding) => void;
  canAccept: boolean;
  onClose: () => void;
  onAccept: (f: VulnerabilityFinding) => void;
}) {
  const ofRepository = useContext(LockFilesOnly);
  if (!finding) return null;
  const headline = advisoryHeadline(finding);
  const elsewhereLabel = finding.fixDetails?.packages || finding.fixDetails?.described || finding.fixDetails?.record ? "In the advisory" : "About the fix";
  // What the step does not already say.
  const elsewhere = describeFixDetails(finding.fixAnswer, finding.fixDetails, finding.ecosystem).filter((line) => !finding.nextStep?.text.includes(line));
  const availability = describeAvailability(finding.fixDetails);
  const row = (label: string, value: React.ReactNode) => (
    <div className="grid grid-cols-[130px_minmax(0,1fr)] gap-3 py-1.5">
      <dt className="text-xs text-text-muted">{label}</dt>
      <dd className="text-sm text-text-base">{value}</dd>
    </div>
  );
  return (
    <Modal
      open
      onClose={onClose}
      wide
      title={`${shownId(finding)} in ${finding.componentName} ${finding.componentVersion ?? ""}`.trim()}
      footer={
        <>
          {ofRepository ? null : (
            <Link
              to={advisoryPath(finding)}
              className="mr-auto inline-flex items-center text-sm font-medium text-accent hover:underline"
            >
              More info: {shownId(finding)} across every project →
            </Link>
          )}
          {canAccept && !finding.suppressed ? <Button onClick={() => onAccept(finding)}>Accept risk</Button> : null}
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          {finding.knownExploited ? (
            <KevBadge />
          ) : null}
          {finding.suppressed ? <Badge tone="neutral">accepted risk</Badge> : null}
          {otherIds(finding).length > 0 ? (
            <span className="font-mono text-xs text-text-faint">{otherIds(finding).join(", ")}</span>
          ) : null}
        </div>
        {headline ? <p className="text-sm text-text-base">{headline}</p> : null}
        {finding.description && finding.description !== headline ? (
          <p className="max-h-40 overflow-y-auto text-xs whitespace-pre-line text-text-muted">{finding.description}</p>
        ) : null}
        <dl className="divide-y divide-border-base border-y border-border-base">
          {row(
            "Package",
            <span className="flex flex-wrap items-center gap-2">
              <Link
                to={`/search?name=${encodeURIComponent(finding.componentName)}&match=exact`}
                className="font-medium text-accent hover:underline"
              >
                {finding.componentName}
              </Link>
              <Mono>{finding.componentVersion ?? "unknown"}</Mono>
              <EcosystemBadge ecosystem={finding.ecosystem} />
              <span className="text-xs text-text-muted">{sideOf(finding)}</span>
            </span>,
          )}
          {all.length > 1 && onPick
            ? row(
                "Also in",
                <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
                  {all
                    .filter((f) => f.componentId !== finding.componentId)
                    .map((f) => (
                      <button key={f.componentId} type="button" className="text-accent hover:underline" onClick={() => onPick(f)}>
                        {f.componentName} {f.componentVersion ?? ""}
                      </button>
                    ))}
                </span>,
              )
            : null}
          {row("Where", <ComponentLocationCell location={finding.location} />)}
          {row(
            "Fixed in",
            <FixCell
              fixState={finding.fixState}
              fixVersions={finding.fixVersions}
              installed={finding.componentVersion}
              sources={finding.sources}
              step={finding.nextStep}
              answer={finding.fixAnswer}
            />,
          )}
          {availability.length > 0
            ? row("Availability", <span className="block space-y-0.5 text-xs text-text-muted">{availability.map((line) => <span key={line} className="block [overflow-wrap:anywhere]">{line}</span>)}</span>)
            : null}
          {finding.nextStep
            ? row(
                "What to do",
                <>
                  <span className="font-medium">{finding.nextStep.title}</span>
                  <span className="mt-0.5 block text-xs text-text-muted">{finding.nextStep.text}</span>
                </>,
              )
            : null}
          {elsewhere.length > 0
            ? row(elsewhereLabel, <span className="block space-y-1 text-xs text-text-muted">{elsewhere.map((line) => <span key={line} className="block [overflow-wrap:anywhere]">{line}</span>)}</span>)
            : null}
          {finding.mentionedVersion
            ? row("Mentioned", <span className="text-xs text-text-muted">The description mentions {finding.mentionedVersion}. Not confirmed by a scanner.</span>)
            : null}
          {row(
            "Scores",
            <span className="nums text-sm">
              CVSS {finding.cvssBaseScore?.toFixed(1) ?? "-"}
              {finding.epssScore !== null ? ` · EPSS ${(finding.epssScore * 100).toFixed(1)}% chance of attack in 30 days` : ""}
            </span>,
          )}
          {row("Attack from", <AttackVectorBadge exploitability={finding.exploitability} />)}
          {finding.cwes.length > 0 ? row("Weakness", <Mono>{finding.cwes.join(", ")}</Mono>) : null}
          {finding.suppressed ? row("Accepted because", finding.suppressionReason ?? "-") : null}
        </dl>
        <details className="text-xs">
          <summary className="cursor-pointer font-medium text-text-base">Scanner details</summary>
          <div className="mt-1.5 space-y-1 [overflow-wrap:anywhere] text-text-muted">
            {finding.sources.length > 0 ? finding.sources.map((s) => <p key={`${s.scanner}-${s.advisoryId}`}>{describeSource(s)}</p>) : <FoundBy scanners={finding.foundBy} />}
          </div>
        </details>
        {finding.urls.length > 0 ? (
          <div>
            <p className="mb-1 text-xs text-text-muted">References</p>
            <ul className="space-y-0.5">
              {finding.urls.slice(0, 5).map((u) => (
                <li key={u} className="truncate text-xs">
                  <a href={u} target="_blank" rel="noreferrer noopener" className="text-accent hover:underline">
                    {u}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

/**
 * Accepting a risk.
 *
 * A reason is required, and the scope defaults to the narrowest option that makes sense
 * where the dialog was opened from. Both are deliberate: an unexplained suppression is
 * indistinguishable from a mistake six months later, and an estate-wide one entered by
 * accident silently hides a real finding everywhere.
 */
function AcceptRiskModal({
  finding,
  projectId,
  onClose,
}: {
  finding: VulnerabilityFinding | null;
  projectId?: string;
  onClose: () => void;
}) {
  const create = useCreateSuppression();
  const [reason, setReason] = useState("");
  const [scope, setScope] = useState<"package" | "project" | "everywhere">("package");
  /*
    No default. The three statuses are not degrees of the same thing -- "the scanner was
    wrong" and "this is real and we accept it" are opposite claims -- and a pre-selected one
    would be accepted by whoever is in a hurry, which is most people most of the time. What
    gets published to other organizations should not have a path of least resistance.
  */
  const [vexStatus, setVexStatus] = useState<VexStatus | "">("");
  const [justification, setJustification] = useState<VexJustification | "">("");

  if (!finding) return null;

  // Captured after the null check so the closure below has a narrowed value.
  const target = finding;
  const needsJustification = vexStatus !== "" && requiresJustification(vexStatus);
  const complete =
    reason.trim().length >= 3 && vexStatus !== "" && (!needsJustification || justification !== "");

  function submit() {
    if (vexStatus === "") return;
    create.mutate(
      {
        vulnerabilityId: target.vulnerabilityId,
        ...(scope === "package" ? { componentId: target.componentId } : {}),
        ...(scope === "project" && projectId ? { projectId } : {}),
        reason: reason.trim(),
        vexStatus,
        // Sent only where it means something. The API rejects a justification on any other
        // status rather than ignoring it, so a stale value left in state would be a 400.
        ...(requiresJustification(vexStatus) && justification !== "" ? { vexJustification: justification } : {}),
      },
      {
        onSuccess: () => {
          setReason("");
          setVexStatus("");
          setJustification("");
          onClose();
        },
      },
    );
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={`Accept ${shownId(finding)}`}
      footer={
        <>
          <Button onClick={onClose} disabled={create.isPending}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!complete || create.isPending} onClick={submit}>
            {create.isPending ? "Saving…" : "Accept risk"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-xs text-text-muted">
          This finding will be excluded from every count, ranking and dashboard, and listed under
          Accepted risks in the admin panel with your name against it. It is hidden, not deleted.
        </p>

        <FormRow label="Applies to" htmlFor="accept-scope">
          <Select
            id="accept-scope"
            value={scope}
            onChange={(v) => setScope(v as typeof scope)}
            ariaLabel="Suppression scope"
            options={[
              {
                value: "package",
                label: `Only ${finding.componentName} ${finding.componentVersion ?? ""}`.trim(),
              },
              ...(projectId ? [{ value: "project", label: "Only this project, in every environment" }] : []),
              { value: "everywhere", label: "Everywhere in the estate" },
            ]}
          />
        </FormRow>

        <FormRow
          label="Why is this risk accepted?"
          htmlFor="accept-reason"
          hint="Required. This is the record someone reads when they ask why a known CVE was not being reported."
        >
          <Textarea id="accept-reason" rows={3} value={reason} onChange={setReason} />
        </FormRow>

        <FormRow
          label="What are you claiming?"
          htmlFor="accept-vex-status"
          hint="Published in the VEX document that goes out with this project's SBOM. Internally these three read the same; to somebody outside they do not."
        >
          <Select
            id="accept-vex-status"
            value={vexStatus}
            onChange={(v) => {
              setVexStatus(v as VexStatus | "");
              // Cleared on every change, so a justification chosen for "not affected" cannot
              // survive a switch to a status where it would be a claim about the wrong thing.
              setJustification("");
            }}
            ariaLabel="VEX status"
            options={[
              { value: "", label: "Choose one…" },
              ...vexStatuses.map((status) => ({
                value: status,
                label: VEX_STATUS_LABELS[status],
              })),
            ]}
          />
        </FormRow>

        {vexStatus !== "" ? (
          /*
            Set off by a rule so it reads as "this is what you just chose" rather than as a
            second sentence of the field's own instructions. Stacked as plain grey paragraphs
            the two were indistinguishable, and only one of them changes with the selection.
          */
          <p className="-mt-2 border-l-2 border-border-strong pl-3 text-xs text-text-muted">
            {VEX_STATUS_HINTS[vexStatus]}
          </p>
        ) : null}

        {needsJustification ? (
          <FormRow
            label="Why is it not affected?"
            htmlFor="accept-vex-justification"
            hint="Required. VEX consumers reject a 'not affected' with no stated reason, and rightly."
          >
            <Select
              id="accept-vex-justification"
              value={justification}
              onChange={(v) => setJustification(v as VexJustification | "")}
              ariaLabel="VEX justification"
              options={[
                { value: "", label: "Choose one…" },
                ...vexJustifications.map((j) => ({
                  value: j,
                  label: VEX_JUSTIFICATION_LABELS[j],
                })),
              ]}
            />
          </FormRow>
        ) : null}

        <FormError error={create.error} />
      </div>
    </Modal>
  );
}

/**
 * A team lead accepting a risk on one of their squads' projects.
 *
 * Always this project only, and the end date is required: the risk comes back on its own when
 * the date passes. The claim (real and accepted, or not reached) is chosen as on the
 * administrator's form, for the same reason - it is published in VEX documents.
 */
function LeadAcceptRiskModal({
  finding,
  projectId,
  onClose,
}: {
  finding: VulnerabilityFinding | null;
  projectId: string;
  onClose: () => void;
}) {
  const accept = useAcceptRisk(projectId);
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [scope, setScope] = useState<"package" | "project">("package");
  const [vexStatus, setVexStatus] = useState<VexStatus | "">("");
  const [justification, setJustification] = useState<VexJustification | "">("");

  const roleName = useRoleName();

  if (!finding) return null;
  const target = finding;
  const today = new Date().toISOString().slice(0, 10);
  const needsJustification = vexStatus !== "" && requiresJustification(vexStatus);
  const complete =
    reason.trim().length >= 3 && until > today && vexStatus !== "" && (!needsJustification || justification !== "");

  function submit() {
    if (vexStatus === "") return;
    accept.mutate(
      {
        vulnerabilityId: target.vulnerabilityId,
        ...(scope === "package" ? { componentId: target.componentId } : {}),
        reason: reason.trim(),
        // The end of the chosen day, in the browser's time zone.
        expiresAt: new Date(`${until}T23:59:59`).toISOString(),
        vexStatus,
        ...(requiresJustification(vexStatus) && justification !== "" ? { vexJustification: justification } : {}),
      },
      {
        onSuccess: () => {
          setReason("");
          setUntil("");
          setVexStatus("");
          setJustification("");
          onClose();
        },
      },
    );
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={`Accept ${shownId(finding)} in this project`}
      footer={
        <>
          <Button onClick={onClose} disabled={accept.isPending}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!complete || accept.isPending} onClick={submit}>
            {accept.isPending ? "Saving…" : "Accept risk"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-xs text-text-muted">
          As {roleName("squad_lead").toLowerCase()} or {roleName("tribe_manager").toLowerCase()} of this project you decide
          this alone. It is left out of this project's counts and action plan in every environment until the end date, then it comes back by
          itself. It is recorded with your name and listed under Accepted risks.
        </p>
        <FormRow label="Applies to" htmlFor="lead-accept-scope">
          <Select
            id="lead-accept-scope"
            value={scope}
            onChange={(v) => setScope(v as typeof scope)}
            ariaLabel="Accepted risk scope"
            options={[
              { value: "package", label: `Only ${finding.componentName} ${finding.componentVersion ?? ""} in this project`.trim() },
              { value: "project", label: "Every package in this project" },
            ]}
          />
        </FormRow>
        <FormRow label="Until (required)" htmlFor="lead-accept-until">
          <input
            id="lead-accept-until"
            type="date"
            min={today}
            value={until}
            onChange={(e) => setUntil(e.target.value)}
            className="h-[34px] w-full rounded-md border border-border-strong bg-bg-raised px-2 text-sm text-text-base"
          />
        </FormRow>
        <FormRow label="Why (required)" htmlFor="lead-accept-reason">
          <Textarea id="lead-accept-reason" value={reason} onChange={setReason} rows={3} />
        </FormRow>
        <FormRow label="What is being claimed" htmlFor="lead-accept-vex">
          <Select
            id="lead-accept-vex"
            value={vexStatus}
            onChange={(v) => setVexStatus(v as VexStatus | "")}
            ariaLabel="VEX status"
            options={[{ value: "", label: "Choose…" }, ...vexStatuses.map((v) => ({ value: v, label: VEX_STATUS_LABELS[v] }))]}
          />
        </FormRow>
        {needsJustification ? (
          <FormRow label="Justification" htmlFor="lead-accept-justification">
            <Select
              id="lead-accept-justification"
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

/**
 * Sort control for a findings table whose state lives in `FindingsFilters`.
 *
 * Both callers hold those filters in component state rather than the URL, so the sort rides
 * along in the same object instead of being threaded separately. Resets to page 1 on every
 * change, like the other filters - a re-sort makes the current page number meaningless.
 */
export function useFindingsSort(
  filters: FindingsFilters,
  onChange: (patch: Partial<FindingsFilters>) => void,
): SortControl<(typeof findingSort)["fields"][number]> {
  return useServerSort(findingSort, filters, (patch) => onChange({ ...patch, page: 1 }));
}

/** One row per package and advisory, as the findings table shows them. */
export const FINDING_EXPORT_COLUMNS: ExportColumn<VulnerabilityFinding>[] = [
  { header: "Severity", value: (f) => f.severity, width: 10 },
  { header: "Advisory", value: (f) => shownId(f), width: 22 },
  { header: "Aliases", value: (f) => exportList(otherIds(f)), width: 22 },
  { header: "Package", value: (f) => f.componentName, width: 32 },
  { header: "Version", value: (f) => f.componentVersion, width: 16 },
  { header: "Ecosystem", value: (f) => f.ecosystem, width: 12 },
  { header: "Kind", value: (f) => f.kind, width: 10 },
  { header: "Fix State", value: (f) => f.fixState, width: 12 },
  { header: "Fixed In", value: (f) => exportList(f.fixVersions), width: 20 },
  { header: "Found By", value: (f) => exportList(f.foundBy.map((s) => VULN_SCANNER_LABELS[s])), width: 22 },
  {
    header: "Per Scanner",
    value: (f) =>
      f.sources
        .map((s) => `${VULN_SCANNER_LABELS[s.scanner]}: ${s.fixVersions.length > 0 ? `fixed in ${s.fixVersions.join(", ")}` : s.fixState}${s.affectedRange ? ` (affects ${s.affectedRange})` : ""}`)
        .join("; "),
    width: 60,
  },
  { header: "CVSS", value: (f) => f.cvssBaseScore, width: 7 },
  { header: "EPSS", value: (f) => f.epssScore, width: 8 },
  { header: "KEV", value: (f) => (f.knownExploited ? "yes" : "no"), width: 14 },
  { header: "Attack From", value: (f) => exportAttackVector(f.exploitability), width: 34 },
  { header: "Accepted Risk", value: (f) => (f.suppressed ? "yes" : "no"), width: 13 },
  { header: "Accepted Risk Reason", value: (f) => f.suppressionReason, width: 30 },
  ...locationColumns<VulnerabilityFinding>((f) => f.location),
  { header: "Summary", value: (f) => f.summary, width: 40 },
  { header: "Description", value: (f) => f.description, width: 60 },
  { header: "Weaknesses (CWE)", value: (f) => exportList(f.cwes), width: 18 },
  { header: "Data Source", value: (f) => f.dataSource, width: 30 },
  { header: "References", value: (f) => exportList(f.urls), width: 50 },
  { header: "Package URL", value: (f) => f.purl, width: 50 },
  // At the end: scripts read the columns above by position.
  { header: "Major upgrade", value: (f) => (f.nextStep?.majorUpgrade ? "yes" : "no"), width: 14 },
  { header: "What to do", value: (f) => (f.nextStep ? stepInWords(f.nextStep) : null), width: 60 },
  // Only what 0.18.0 added: the answers known before are in the columns above.
  {
    header: "Fix From",
    value: (f) =>
      [f.fixAnswer && f.fixAnswer !== "scanner" && f.fixAnswer !== "description" ? FIX_ANSWER_LABELS[f.fixAnswer] : null, ...describeFixDetails(f.fixAnswer, f.fixDetails, f.ecosystem), ...describeAvailability(f.fixDetails)]
        .filter(Boolean)
        .join(". ") || null,
    width: 60,
    onlyWhenUsed: true,
  },
];

/**
 * A build's vulnerabilities: the totals, the filters, and the findings by package or one by one.
 * The project page and the build page both show this, so they cannot drift apart.
 */
export function BuildFindings({
  title,
  subtitle,
  hint,
  path,
  filename,
  projectId,
  canAcceptRisk = false,
  source,
  repository,
}: {
  title: string;
  subtitle?: string;
  hint?: string;
  /** The findings address of the project or the build. */
  path: string;
  filename: string;
  projectId: string | undefined;
  canAcceptRisk?: boolean;
  /** Whether the project's own packages were checked for this build. */
  source: SourceStatus | null | undefined;
  /** The packages of a repository no project checks: one side only, and no totals of a build. */
  repository?: { notChecked: number };
}) {
  const { isAdmin } = useAuth();
  const { filters: chosen, onChange, view, setView } = useFindingsFilters();
  const filters = useMemo((): FindingsFilters => (repository ? { ...chosen, scope: "app" } : chosen), [chosen, repository !== undefined]); // eslint-disable-line react-hooks/exhaustive-deps
  const [viewing, setViewing] = useState<{ finding: VulnerabilityFinding; all: VulnerabilityFinding[] } | null>(null);
  const flatParams = useMemo(() => findingsParams(filters), [filters]);
  const { sortBy: _by, sortDir: _dir, page: _page, pageSize: _size, ...shared } = flatParams;
  const sort = useFindingsSort(filters, onChange);
  const flat = useFindingsList(path, flatParams, view === "findings");
  const rows = usePackageRows(path, { ...shared, page: filters.page, imagePage: filters.imagePage }, view === "packages");
  const query = view === "packages" ? rows : flat;
  const shows = view === "packages" ? rows.data?.report?.shows : flat.data?.shows;
  const mayAccept = projectId !== undefined && (isAdmin || canAcceptRisk);
  const filtered = filters.show !== "all" || activeFilterCount(filters) - Number(filters.includeSuppressed) > 0;

  return (
    <FindingsCard
      title={title}
      subtitle={subtitle}
      hint={hint}
      filters={filters}
      shows={shows}
      onChange={onChange}
      exportFrom={{ path, filename }}
      oneSide={repository !== undefined}
      list={
        // On a phone a line of its own, above the other buttons.
        <div role="group" aria-label="List" className="flex shrink-0 gap-0.5 rounded-md bg-bg-subtle p-0.5 max-sm:w-full">
          {(
            [
              ["packages", "By package"],
              ["findings", "Every finding"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-pressed={view === id}
              onClick={() => setView(id)}
              className={`rounded font-medium whitespace-nowrap transition-colors max-sm:flex-1 ${view === id ? "bg-bg-raised text-text-base shadow-sm ring-1 ring-border-strong" : "text-text-muted hover:text-text-base"}`}
            >
              {label}
            </button>
          ))}
        </div>
      }
    >
      {repository && repository.notChecked > 0 ? (
        <p className="px-4 py-2 text-xs text-text-muted" role="status">
          {formatNumber(repository.notChecked)} {repository.notChecked === 1 ? "package is" : "packages are"} still to be checked, so this list can grow. Packages of current builds go first.
        </p>
      ) : null}
      {query.data && !repository ? <StillChecking breakdown={query.data.breakdown} /> : null}
      {view === "findings" && query.data && !repository ? <BreakdownTiles breakdown={query.data.breakdown} source={source} /> : null}
      {view === "packages" ? (
        <PackageRowsTable
          report={rows.data?.report}
          isLoading={rows.isLoading}
          isFetching={rows.isFetching}
          error={rows.error}
          onRetry={() => void rows.refetch()}
          path={path}
          params={shared}
          filtered={filtered}
          source={source}
          projectId={projectId}
          canAccept={mayAccept}
          appTitle={repository ? "Packages in the Repository" : undefined}
          onPage={(side, page) => onChange(side === "app" ? { page } : { imagePage: page })}
          onOpenFinding={(finding, all) => setViewing({ finding, all })}
        />
      ) : flat.error ? (
        <ErrorBanner error={flat.error} onRetry={() => void flat.refetch()} />
      ) : (
        <FindingsTable
          sort={sort}
          data={flat.data}
          isLoading={flat.isLoading}
          isFetching={flat.isFetching}
          projectId={projectId}
          canAcceptRisk={canAcceptRisk}
          neverAccept={repository !== undefined}
          onPageChange={(page) => onChange({ page })}
        />
      )}
      {/* From the details of a row: everything known about one finding, the same popup as the flat list. */}
      <FindingDetailModal
        finding={viewing?.finding ?? null}
        all={viewing?.all}
        onPick={(finding) => setViewing((v) => v && { ...v, finding })}
        canAccept={false}
        onClose={() => setViewing(null)}
        onAccept={() => undefined}
      />
    </FindingsCard>
  );
}

/** Wraps a findings list in the standard card, with filters in the header. */
export function FindingsCard({
  title,
  subtitle,
  hint,
  filters,
  shows,
  onChange,
  exportFrom,
  oneSide,
  list,
  children,
}: {
  title: string;
  subtitle?: string;
  /** Shown on hover over the title. */
  hint?: string;
  filters: FindingsFilters;
  /** How many findings each choice of the first filter has. */
  shows: PackageRowsReport["shows"] | undefined;
  onChange: (patch: Partial<FindingsFilters>) => void;
  /** Changes between the two lists. */
  list?: React.ReactNode;
  /** The findings endpoint and a file name stem, for "Export table" under the current filters. */
  exportFrom?: { path: string; filename: string };
  /** Only application packages can be in the list, so the side is no choice. */
  oneSide?: boolean;
  children: React.ReactNode;
}) {
  return (
    <Card>
      <CardHeader
        title={title}
        subtitle={subtitle}
        hint={hint}
        actions={
          <>
            {list}
            <FindingsFilterBar filters={filters} shows={shows} onChange={onChange} oneSide={oneSide} />
            {exportFrom ? (
              <ExportTableButton
                title="Vulnerabilities"
                filename={exportFrom.filename}
                fetchRows={(progress) =>
                  fetchAllPages<VulnerabilityFinding>(exportFrom.path, findingsParams(filters), progress)
                }
                columns={FINDING_EXPORT_COLUMNS}
              />
            ) : null}
          </>
        }
      />
      {children}
    </Card>
  );
}
