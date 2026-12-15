import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  BULK_MATCH_CAP_PER_ENTRY,
  BULK_PACKAGE_ROWS_MAX,
  BULK_SEARCH_MAX_ENTRIES,
  type BulkPackageRow,
  type BulkSearchResult,
  componentSearchSort,
  packageSearchSort,
  sortDirections,
  type BulkRollupRow,
} from "@sbom/shared";
import { useClientSort, useServerSort } from "../lib/useSort.ts";
import { ComponentHitsTable } from "../components/ComponentHitsTable.tsx";
import { PackagesTable } from "../components/PackageResults.tsx";
import { EnvironmentFilter } from "./ComponentSearchPage.tsx";
import { formatNumber, formatRelative } from "../lib/format.ts";
import { useSubmitPackageList } from "../lib/mutations.ts";
import {
  bulkSearchXlsxUrl,
  useBulkSearch,
  useEnvironments,
  useRecentPackageLists,
  type BulkSearchOptions,
} from "../lib/queries.ts";
import { readBool, readEnum, readNumber, readStringList, useUrlState } from "../lib/useUrlState.ts";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  EmptyState,
  ErrorBanner,
  FormError,
  LoadingBlock,
  Mono,
  Pagination,
  Td,
  Textarea,
  Th,
} from "../components/ui.tsx";

/**
 * Bulk package list search.
 *
 * Answers a different question from the single search: not "who ships X" but "of
 * these N packages, which are in the estate at all". That inverts what matters -
 * if three of forty are present, the answer is mostly about the thirty-seven that
 * are not - so the default view is one row per submitted line, misses included.
 *
 * Submitting navigates to `/search/list/:id`. The list has to travel in a POST
 * body (several hundred packages will not fit in a URL), and persisting it is what
 * gives the results an address to share; making that the only read path means a
 * fresh search and a colleague's link render through identical code.
 */

const SCOPES = ["current", "historical", "all"] as const;
const VIEWS = ["rollup", "matches"] as const;

const SCOPE_LABELS: Record<(typeof SCOPES)[number], string> = {
  current: "Currently used",
  historical: "Previously used, not now",
  all: "Both",
};

const PLACEHOLDER = `logaas
@wb-track/shared-front
cnapp-ui
keyv@6.0.0`;

const MATCHES = ["exact", "contains"] as const;
const SORT_FIELDS = componentSearchSort.fields;

const urlSpec = {
  defaults: {
    scope: "current" as const,
    view: "rollup" as const,
    includeInactive: false,
    // Exact by default, the opposite of the single search. A pasted list is an audit:
    // 200 names in, 200 verdicts out. See bulkOptionsSchema for the full reasoning.
    match: "exact" as (typeof MATCHES)[number],
    sortBy: componentSearchSort.defaultField,
    sortDir: componentSearchSort.defaultDirection,
    page: 1,
    environments: [] as string[],
  },
  parse: (params: URLSearchParams) => ({
    scope: readEnum(params, "scope", SCOPES, "current"),
    view: readEnum(params, "view", VIEWS, "rollup"),
    includeInactive: readBool(params, "includeInactive"),
    match: readEnum(params, "match", MATCHES, "exact"),
    sortBy: readEnum(params, "sortBy", SORT_FIELDS, componentSearchSort.defaultField),
    sortDir: readEnum(params, "sortDir", sortDirections, componentSearchSort.defaultDirection),
    page: readNumber(params, "page", 1),
    environments: readStringList(params, "environments"),
  }),
};

export function BulkPackageSearch() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { state, setState } = useUrlState(urlSpec);
  const options: BulkSearchOptions = state;

  const [text, setText] = useState("");
  const submit = useSubmitPackageList();
  const query = useBulkSearch(id, options);
  // Server-side: the matches view is paginated at 100 rows.
  const sort = useServerSort(componentSearchSort, state, setState);
  const recent = useRecentPackageLists();

  // Repopulate the box from a shared link, including the lines that failed to
  // parse - those are the ones the recipient will want to fix.
  useEffect(() => {
    if (query.data?.input) setText(query.data.input);
  }, [query.data?.input]);

  function run() {
    const input = text.trim();
    if (input === "") return;
    submit.mutate(
      { input, ...options, page: 1, pageSize: 100 },
      {
        onSuccess: (result) => {
          navigate(`/search/list/${result.queryId}?${urlParams(options)}`);
        },
      },
    );
  }

  const result = query.data;
  const { data: environmentList } = useEnvironments();
  // As in the one-package search: the column only when the reader can see more than one.
  const showEnvironment = (environmentList?.environments.length ?? 0) > 1;

  return (
    <>
      {/* The same Environments row as the one-package search, in the same place. */}
      <EnvironmentFilter selected={state.environments} onChange={(environments) => setState({ environments })} />

      <Card className="mb-4">
        <CardHeader
          title="Paste A Package List"
          subtitle={`One package per line, with or without a version. Accepts name@version, pip pins (django==4.2.1), purls, maven coordinates, and tab- or comma-separated columns. Up to ${formatNumber(BULK_SEARCH_MAX_ENTRIES)} packages.`}
          actions={
            <>
              <Button variant="primary" onClick={run} disabled={submit.isPending || text.trim() === ""}>
                {submit.isPending ? "Searching…" : "Search list"}
              </Button>
              {text !== "" ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setText("");
                    navigate("/search?mode=list");
                  }}
                >
                  Clear
                </Button>
              ) : null}
            </>
          }
        />
        <div className="p-3">
          <Textarea
            id="bulk-input"
            value={text}
            onChange={setText}
            rows={8}
            placeholder={PLACEHOLDER}
          />
          <FormError error={submit.error} />
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-border-base px-3 py-2">
          <span className="text-[11px] font-medium text-text-muted">Usage</span>
          <div role="radiogroup" aria-label="Usage scope" className="flex flex-wrap gap-1">
            {SCOPES.map((scope) => (
              <button
                key={scope}
                type="button"
                role="radio"
                aria-checked={state.scope === scope}
                onClick={() => setState({ scope })}
                className={`rounded-md px-2 py-1 text-xs transition-colors ${
                  state.scope === scope
                    ? "bg-accent-subtle font-medium text-accent"
                    : "text-text-muted hover:bg-bg-subtle hover:text-text-base"
                }`}
              >
                {SCOPE_LABELS[scope]}
              </button>
            ))}
          </div>
          <span aria-hidden="true" className="text-border-strong">
            |
          </span>
          <Checkbox
            checked={state.match === "exact"}
            onChange={(v) => setState({ match: v ? "exact" : "contains" })}
            label="Exact name match"
          />
          <Checkbox
            checked={state.includeInactive}
            onChange={(v) => setState({ includeInactive: v })}
            label="Include inactive projects"
          />
        </div>

        {/*
          Scope narrows the matching projects, not the found/not-found verdict.
          Said out loud because the opposite assumption would make a "not found" row
          mean something much weaker than it does.
        */}
        <p className="border-t border-border-base px-3 py-2 text-[11px] text-text-faint">
          Usage narrows which projects are listed. Whether a package exists at all is always
          reported against the full retained history, so “not found” means never seen - not merely
          absent today.{" "}
          {state.match === "exact"
            ? "Each line matches one package, by exact name."
            : `Each line matches every package whose name contains it, up to ${BULK_MATCH_CAP_PER_ENTRY} per line.`}
        </p>
      </Card>

      {recent.data && recent.data.length > 0 && !id ? (
        <Card className="mb-4">
          <CardHeader title="Recent Lists" subtitle="Lists searched recently, by anyone." />
          <div className="flex flex-wrap gap-2 p-3">
            {recent.data.map((list) => (
              <Link
                key={list.id}
                to={`/search/list/${list.id}`}
                className="rounded-md border border-border-base px-2 py-1.5 text-xs text-text-muted transition-colors hover:border-accent hover:text-accent"
                title={`${list.entryCount} packages · last opened ${formatRelative(list.lastAccessedAt)}`}
              >
                <span className="font-medium">{list.entryCount} packages</span>
                <span className="ml-1.5 text-text-faint">{list.preview.join(", ")}…</span>
              </Link>
            ))}
          </div>
        </Card>
      ) : null}

      {query.error ? <ErrorBanner error={query.error} onRetry={() => void query.refetch()} /> : null}

      {!id ? (
        <Card>
          <EmptyState
            title="Search a list of packages"
            hint="Paste one package per line above. Every submitted list gets a shareable link, and the results download as an Excel workbook."
          />
        </Card>
      ) : query.isLoading ? (
        <LoadingBlock label="Searching the list" />
      ) : result ? (
        <>
          <ParseNotices result={result} />

          <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Tile label="Packages searched" value={result.parse.entries} />
            <Tile
              label="In a current build"
              value={result.summary.inCurrentUse}
              tone={result.summary.inCurrentUse > 0 ? "warn" : "ok"}
            />
            {/*
              "No match", not "not found anywhere": a pinned version that misses
              counts here even though the package itself is deployed, so the
              stronger wording would overclaim.
            */}
            <Tile label="No match" value={result.summary.notFound} tone="ok" />
            <AffectedTile summary={result.summary} />
          </div>

          <Card>
            <CardHeader
              title="Results"
              subtitle={
                state.view === "rollup"
                  ? "One row per package, ecosystem and environment, under the line of your list it answers. Lines that matched nothing keep a row."
                  : `${formatNumber(result.matches?.total ?? 0)} project - package pair${
                      (result.matches?.total ?? 0) === 1 ? "" : "s"
                    }`
              }
              actions={
                <>
                  <div className="flex overflow-hidden rounded-md border border-border-strong">
                    {VIEWS.map((view) => (
                      <button
                        key={view}
                        type="button"
                        onClick={() => setState({ view, page: 1 })}
                        aria-pressed={state.view === view}
                        className={`px-2.5 py-1 text-xs font-medium transition-colors ${
                          state.view === view
                            ? "bg-accent text-white"
                            : "bg-bg-raised text-text-muted hover:bg-bg-subtle hover:text-text-base"
                        }`}
                      >
                        {view === "rollup" ? "By package" : "By project"}
                      </button>
                    ))}
                  </div>
                  {/*
                    A plain link, not a fetch: the endpoint is a GET on the saved
                    list, which is the payoff for persisting it - no re-posting the
                    body and no synthesised blob URL.
                  */}
                  <a
                    href={bulkSearchXlsxUrl(id, options)}
                    className="inline-flex items-center justify-center rounded-md bg-accent px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-accent-hover"
                  >
                    Download Excel
                  </a>
                </>
              }
            />

            {state.view === "rollup" ? (
              <LineTable
                lines={result.rollup}
                packages={result.packages ?? { rows: [], truncated: false, vulnScanningEnabled: false }}
                includeInactive={state.includeInactive}
                showEnvironment={showEnvironment}
              />
            ) : !result.matches || result.matches.items.length === 0 ? (
              <EmptyState
                title="No matches"
                hint={
                  state.scope === "current"
                    ? "No project currently ships any package on this list. Try “Previously used, not now”."
                    : "No project matched any package on this list in this scope."
                }
              />
            ) : (
              <>
                <ComponentHitsTable hits={result.matches.items} sort={sort} />
                <Pagination
                  page={result.matches.page}
                  pageSize={result.matches.pageSize}
                  total={result.matches.total}
                  totalPages={result.matches.totalPages}
                  onPageChange={(page) => setState({ page })}
                  isFetching={query.isFetching}
                />
              </>
            )}
          </Card>
        </>
      ) : null}
    </>
  );
}

function urlParams(options: BulkSearchOptions): URLSearchParams {
  const params = new URLSearchParams();
  for (const id of options.environments) params.append("environments", id);
  const set = (key: string, value: string) => params.set(key, value);
  if (options.scope !== "current") set("scope", options.scope);
  if (options.view !== "rollup") set("view", options.view);
  if (options.includeInactive) set("includeInactive", "true");
  if (options.match !== "exact") set("match", options.match);
  if (options.sortBy !== componentSearchSort.defaultField) set("sortBy", options.sortBy);
  if (options.sortDir !== componentSearchSort.defaultDirection) set("sortDir", options.sortDir);
  return params;
}

function Tile({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone?: "warn" | "ok";
}) {
  const toneClass = tone === "warn" ? "text-warn" : tone === "ok" ? "text-ok" : "text-text-base";
  return (
    <div className="rounded-lg border border-border-base bg-bg-raised px-4 py-3">
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">{label}</p>
      <p className={`nums mt-1 text-2xl font-semibold ${toneClass}`}>{formatNumber(value)}</p>
    </div>
  );
}

/**
 * Projects affected. One figure when one environment was searched; with several, one line per
 * environment - a single figure would add environments up.
 */
function AffectedTile({ summary }: { summary: BulkSearchResult["summary"] }) {
  const byEnv = summary.affectedByEnvironment;
  if (byEnv.length <= 1) return <Tile label="Projects affected" value={summary.projectsAffected} />;
  return (
    <div className="rounded-lg border border-border-base bg-bg-raised px-4 py-3">
      <p className="text-[11px] font-medium uppercase tracking-wide text-text-faint">Projects affected</p>
      <ul className="mt-1 space-y-0.5">
        {byEnv.map((e) => (
          <li key={e.environmentId} className="flex items-baseline justify-between gap-3 text-xs">
            <span className="truncate text-text-muted">{e.environmentName}</span>
            <span className="nums text-sm font-semibold text-text-base">{formatNumber(e.projects)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * What the parser made of the input.
 *
 * Shown above the results, not tucked away: a line that was skipped is a package
 * that was *not searched*, and a reader who does not know that will read the
 * verdict as covering their whole list.
 */
function ParseNotices({ result }: { result: { parse: BulkRollupResultParse } }) {
  const { parse } = result;
  const notes: string[] = [];
  if (parse.duplicatesCollapsed > 0) {
    notes.push(
      `${formatNumber(parse.duplicatesCollapsed)} duplicate${parse.duplicatesCollapsed === 1 ? "" : "s"} collapsed`,
    );
  }
  if (parse.constraintsDropped > 0) {
    notes.push(
      `${formatNumber(parse.constraintsDropped)} version range${
        parse.constraintsDropped === 1 ? "" : "s"
      } matched across all versions`,
    );
  }

  if (parse.problems.length === 0 && notes.length === 0 && !parse.truncated) return null;

  return (
    <div className="mb-4 space-y-2">
      {parse.truncated ? (
        <div role="alert" className="rounded-lg border border-warn bg-warn-subtle px-4 py-2.5 text-xs text-warn">
          The list was cut at {formatNumber(BULK_SEARCH_MAX_ENTRIES)} packages. Everything past that was not
          searched - split the list and run it in batches.
        </div>
      ) : null}

      {parse.problems.length > 0 ? (
        <div className="rounded-lg border border-warn bg-warn-subtle px-4 py-2.5">
          <p className="text-xs font-medium text-warn">
            {formatNumber(parse.problems.length)} line
            {parse.problems.length === 1 ? " was" : "s were"} not understood and{" "}
            {parse.problems.length === 1 ? "was" : "were"} not searched
          </p>
          <ul className="mt-1.5 space-y-0.5">
            {parse.problems.slice(0, 8).map((problem) => (
              <li key={problem.line} className="text-xs text-text-muted">
                <span className="text-text-faint">line {problem.line}:</span>{" "}
                <Mono>{problem.raw}</Mono> - {problem.reason}
              </li>
            ))}
            {parse.problems.length > 8 ? (
              <li className="text-xs text-text-faint">
                …and {formatNumber(parse.problems.length - 8)} more
              </li>
            ) : null}
          </ul>
        </div>
      ) : null}

      {notes.length > 0 ? (
        <p className="text-xs text-text-muted">{notes.join(" · ")}.</p>
      ) : null}
    </div>
  );
}

type BulkRollupResultParse = {
  entries: number;
  duplicatesCollapsed: number;
  constraintsDropped: number;
  truncated: boolean;
  problems: Array<{ line: number; raw: string; reason: string }>;
};

/**
 * The results: the one-package search's table, with the line of the list each row answers.
 *
 * One row per package, ecosystem and environment, exactly as in the one-package search, so
 * the two read the same and open the same dropdowns and popups. Three columns lead: the line
 * number, the package asked for and the verdict, merged over all of that line's rows. A line
 * with no rows (not found, or nothing in the environments and usage chosen) keeps one row.
 *
 * Sorting sorts the rows within each line; the lines stay in the order they were pasted, so a
 * reader can go down their own list and the results in step.
 */
function LineTable({
  lines,
  packages,
  includeInactive,
  showEnvironment,
}: {
  lines: readonly BulkRollupRow[];
  packages: NonNullable<BulkSearchResult["packages"]>;
  includeInactive: boolean;
  showEnvironment: boolean;
}) {
  const sort = useClientSort(
    packages.rows,
    packageSearchSort.kind,
    { sortBy: "environment", sortDir: "asc" },
    (row, field) => {
      const v = row.vulnerabilities;
      switch (field) {
        case "name":
          return row.name.toLowerCase();
        case "ecosystem":
          return row.ecosystem;
        case "environment":
          return row.environmentName.toLowerCase();
        case "currentProjects":
          return row.currentProjects;
        case "historicalProjects":
          return row.historicalProjects;
        case "versionsInUse":
          return row.versionsInUse;
        case "advisories":
          return v?.assessed ? v.advisories : null;
        case "critical":
          return v?.critical ?? null;
        case "vulnerableProjects":
          return v?.vulnerableProjects ?? null;
      }
    },
    (row) => `${row.name.toLowerCase()}|${row.ecosystem}|${row.environmentName}`,
  );

  // Back into list order, each line's rows in the chosen order.
  const byLine = new Map<number, BulkPackageRow[]>();
  for (const row of sort.rows) {
    const list = byLine.get(row.line) ?? [];
    list.push(row);
    byLine.set(row.line, list);
  }
  const rows: BulkPackageRow[] = [];
  const gaps: Array<{ key: string; at: number; cells: ReactNode; text: ReactNode }> = [];
  const lineAt = new Map<number, BulkRollupRow>(lines.map((l) => [l.line, l]));
  for (const line of lines) {
    const own = byLine.get(line.line) ?? [];
    if (own.length === 0) {
      gaps.push({
        key: `line-${line.line}`,
        at: rows.length,
        cells: <LeadCells line={line} span={1} />,
        text: line.nameFound
          ? "Nothing in the environments and usage you chose."
          : "Never seen in any scan, current or earlier.",
      });
    }
    rows.push(...own);
  }

  return (
    <>
      {packages.truncated ? (
        <p role="alert" className="border-b border-border-base bg-warn-subtle px-3 py-2 text-xs text-warn">
          Showing the first {formatNumber(BULK_PACKAGE_ROWS_MAX)} rows. Narrow the list or the environments to see the rest.
        </p>
      ) : null}
      <PackagesTable
        rows={rows}
        sort={sort}
        showEnvironment={showEnvironment}
        showVulns={packages.vulnScanningEnabled}
        includeInactive={includeInactive}
        initiallyOpen={false}
        keyOf={(row) => `${row.line}|${row.environmentId}|${row.name}|${row.ecosystem}`}
        gaps={gaps}
        lead={{
          count: 3,
          heads: (
            <>
              <Th fit width="44px" align="right">
                #
              </Th>
              <Th width="160px">Asked</Th>
              <Th width="120px" className="border-r border-border-base">
                Result
              </Th>
            </>
          ),
          groupOf: (index) => String(rows[index]!.line),
          cells: (row, _index, span) => <LeadCells line={lineAt.get(row.line)!} span={span} />,
        }}
      />
    </>
  );
}

/** The line number, the package asked for and the verdict: one set per line, over all its rows. */
function LeadCells({ line, span }: { line: BulkRollupRow; span: number }) {
  return (
    <>
      <Td rowSpan={span} align="right" className="nums border-r text-xs text-text-faint">
        {line.line}
      </Td>
      {/* The name only: the versions are in Versions In Use, and the line as typed is on hover. */}
      <Td rowSpan={span} title={line.raw}>
        <span className="font-medium text-text-base">{line.name}</span>
      </Td>
      <Td rowSpan={span} className="border-r">
        <Verdict row={line} />
      </Td>
    </>
  );
}

/**
 * The verdict for one submitted package.
 *
 * `warn` for "in use" rather than `danger`: it is the row that needs attention,
 * but red would assert that the package is *bad*, and this platform has no
 * vulnerability data to justify that claim.
 *
 * "Not found" gets no badge at all. In a forty-package audit most rows are misses,
 * and leaving them unbadged is what makes the handful that matter visible at a
 * glance.
 */
function Verdict({ row }: { row: BulkRollupRow }) {
  if (row.found && row.currentProjects > 0) {
    return (
      <Badge tone="warn" title="Present in at least one project's latest build.">
        in use
      </Badge>
    );
  }
  if (row.found) {
    return (
      <Badge tone="neutral" title="Was shipped at some point, but no current build contains it.">
        removed
      </Badge>
    );
  }
  if (row.nameFound) {
    return (
      <Badge
        tone="info"
        title="This package is in the estate, but not at the version you asked for. Its rows show the versions that are."
      >
        other version
      </Badge>
    );
  }
  return (
    <span className="text-xs text-text-faint" title="Never seen in any scan, current or historical.">
      not found
    </span>
  );
}
