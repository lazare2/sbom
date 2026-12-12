import { projectHref } from "../lib/projectPaths.ts";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import type { OverviewEnvironment, ProjectMatrixCell, ProjectMatrixRow } from "@sbom/shared";
import {
  Badge,
  Card,
  Checkbox,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  NAME_COLUMN_MIN_WIDTH,
  PageHeader,
  Table,
  TableWrap,
  Td,
  TextInput,
  Th,
} from "../components/ui.tsx";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";
import { formatNumber, formatRelative } from "../lib/format.ts";
import { useAttributeDefinitions, useProjectMatrix } from "../lib/queries.ts";
import { MultiSelect } from "../components/MultiSelect.tsx";
import { FilterBar, FilterField, PanelSection, TogglePills, type FilterChip } from "../components/FilterBar.tsx";
import { BuildCell, Legend } from "../components/ProjectBuilds.tsx";

/** Per environment: no condition, runs there, or does not. */
type Presence = "any" | "deployed" | "missing";

/**
 * "Environments overview": every project the reader can see, one column per environment in stage
 * order.
 *
 * Not an estate of its own and not a sum of estates. Each cell is that environment's own
 * build, read exactly as the environment's pages would read it, side by side so a squad can
 * see where each of its services stands: what runs in test, whether it reached preprod, and
 * whether production is on the same build or behind.
 *
 * A cell opens that build's project in its own environment.
 */
export function AllEnvironmentsPage() {
  const matrix = useProjectMatrix({});
  const { select } = useEnvironment();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [squadSel, setSquadSel] = useState<string[]>([]);
  const [tribeSel, setTribeSel] = useState<string[]>([]);
  /** Attribute key -> values kept; a project matches when any of its values is kept. */
  const [attrSel, setAttrSel] = useState<Record<string, string[]>>({});
  const [presence, setPresence] = useState<Record<string, Presence>>({});
  const [driftOnly, setDriftOnly] = useState(false);
  const definitions = useAttributeDefinitions();
  const [nameOrder, setNameOrder] = useState<"asc" | "desc">("asc");

  const data = matrix.data;
  const environments = data?.environments ?? [];
  const envById = useMemo(() => new Map(environments.map((e) => [e.id, e])), [environments]);

  const sorted = (values: Iterable<string>) => [...new Set(values)].sort((a, b) => a.localeCompare(b));
  const squads = useMemo(() => sorted((data?.projects ?? []).flatMap((p) => p.squads)), [data]);
  const tribes = useMemo(() => sorted((data?.projects ?? []).flatMap((p) => p.tribes)), [data]);
  // Attribute keys the visible projects actually carry, labelled as Administration names them.
  const attrKeys = useMemo(() => sorted((data?.projects ?? []).flatMap((p) => Object.keys(p.attributes))), [data]);
  const attrLabel = (key: string) => definitions.data?.find((d) => d.key === key)?.label ?? key;
  const attrOptions = (key: string) => sorted((data?.projects ?? []).flatMap((p) => p.attributes[key] ?? []));
  const setAttr = (key: string, values: string[]) =>
    setAttrSel((prev) => {
      const next = { ...prev };
      if (values.length > 0) next[key] = values;
      else delete next[key];
      return next;
    });
  const setEnvPresence = (envId: string, want: Presence) =>
    setPresence((prev) => {
      const next = { ...prev };
      if (want === "any") delete next[envId];
      else next[envId] = want;
      return next;
    });
  const clearFilters = () => {
    setSearch("");
    setSquadSel([]);
    setTribeSel([]);
    setAttrSel({});
    setPresence({});
    setDriftOnly(false);
  };

  // Every filter in force, as a removable chip under the search.
  const chips: FilterChip[] = [
    ...(squadSel.length > 0 ? [{ id: "squad", label: "Squad", value: squadSel.join(", "), onRemove: () => setSquadSel([]) }] : []),
    ...(tribeSel.length > 0 ? [{ id: "tribe", label: "Tribe", value: tribeSel.join(", "), onRemove: () => setTribeSel([]) }] : []),
    ...Object.entries(attrSel).map(([key, values]) => ({
      id: `attr-${key}`,
      label: attrLabel(key),
      value: values.join(", "),
      onRemove: () => setAttr(key, []),
    })),
    ...Object.entries(presence).map(([envId, want]) => ({
      id: `env-${envId}`,
      label: envById.get(envId)?.name ?? "Environment",
      value: want === "deployed" ? "deployed" : "not deployed",
      onRemove: () => setEnvPresence(envId, "any"),
    })),
    ...(driftOnly ? [{ id: "drift", label: "Builds", value: "not the same everywhere", onRemove: () => setDriftOnly(false) }] : []),
  ];

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const filtered = (data?.projects ?? []).filter(
      (p) =>
        (needle === "" || p.name.toLowerCase().includes(needle)) &&
        (squadSel.length === 0 || p.squads.some((x) => squadSel.includes(x))) &&
        (tribeSel.length === 0 || p.tribes.some((x) => tribeSel.includes(x))) &&
        Object.entries(attrSel).every(([key, values]) => (p.attributes[key] ?? []).some((v) => values.includes(v))) &&
        Object.entries(presence).every(([envId, want]) => {
          const runs = p.cells.some((c) => c.environmentId === envId);
          return want === "deployed" ? runs : !runs;
        }) &&
        (!driftOnly || p.cells.some((c) => c.promotion === "different")),
    );
    const byName = filtered.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base", numeric: true }));
    return nameOrder === "asc" ? byName : byName.reverse();
  }, [data, search, squadSel, tribeSel, attrSel, presence, driftOnly, nameOrder]);

  const summary = useMemo(() => {
    const all = data?.projects ?? [];
    const cells = all.flatMap((p) => p.cells);
    const production = new Set(environments.filter((e) => e.isProduction).map((e) => e.id));
    return {
      projects: all.length,
      waiting: all.filter((p) => p.cells.some((c) => c.promotion === "different")).length,
      stale: cells.filter((c) => c.stale && c.status !== "inactive").length,
      productionCritical: cells.filter((c) => production.has(c.environmentId) && (c.vulnerabilities?.critical ?? 0) > 0).length,
    };
  }, [data, environments]);

  function open(cell: ProjectMatrixCell) {
    navigate(projectHref(cell));
  }

  return (
    <div className="mx-auto max-w-[1600px] px-5 py-6">
      <PageHeader
        title="Environments Overview"
        subtitle={
          <>
            Every project you can see, with its build in each environment, in deployment order (stage order). A build is{" "}
            <strong className="text-text-base">deployed onward</strong> when the same commit runs in the stage before it. This page
            covers every environment, so the environment selector at the top does not change it.
          </>
        }
      />

      {matrix.error ? <ErrorBanner error={matrix.error} onRetry={() => void matrix.refetch()} /> : null}

      {matrix.isLoading ? (
        <LoadingBlock label="Loading every environment" />
      ) : data ? (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="Projects" value={summary.projects} />
            <Stat
              label="Not on the same build everywhere"
              value={summary.waiting}
              tone={summary.waiting > 0 ? "warn" : undefined}
              hint="At least one stage runs a different build from the stage before it."
            />
            <Stat
              label="Stale builds"
              value={summary.stale}
              tone={summary.stale > 0 ? "warn" : undefined}
              hint="Builds older than the platform's staleness threshold, in any environment."
            />
            <Stat
              label="Production builds with critical findings"
              value={summary.productionCritical}
              tone={summary.productionCritical > 0 ? "danger" : undefined}
            />
          </div>

          <CoveragePanel
            projects={data.projects}
            environments={environments}
            onShowMissing={(envId) => setEnvPresence(envId, "missing")}
          />

          <FilterBar
            search={
              <FilterField label="Search by project name">
                <TextInput value={search} onChange={setSearch} placeholder="payments-api" ariaLabel="Search projects" />
              </FilterField>
            }
            quick={
              <span className="mb-2 self-end text-xs text-text-muted nums">
                {rows.length === summary.projects
                  ? `${formatNumber(rows.length)} projects`
                  : `${formatNumber(rows.length)} of ${formatNumber(summary.projects)} projects`}
              </span>
            }
            chips={chips}
            onClearAll={clearFilters}
            panelCount={chips.length}
            resultLabel={`${formatNumber(rows.length)} of ${formatNumber(summary.projects)} projects match`}
            panel={
              <>
                <PanelSection title="Ownership">
                  <FilterField label="Squad">
                    <MultiSelect label="Squads" options={squads} selected={squadSel} onChange={setSquadSel} />
                  </FilterField>
                  <FilterField label="Tribe">
                    <MultiSelect label="Tribes" options={tribes} selected={tribeSel} onChange={setTribeSel} />
                  </FilterField>
                </PanelSection>
                {attrKeys.length > 0 ? (
                  <PanelSection title="Attributes" note="A project matches when one of its values is chosen.">
                    {attrKeys.map((key) => (
                      <FilterField key={key} label={attrLabel(key)}>
                        <MultiSelect
                          label={attrLabel(key)}
                          options={attrOptions(key)}
                          selected={attrSel[key] ?? []}
                          onChange={(v) => setAttr(key, v)}
                        />
                      </FilterField>
                    ))}
                  </PanelSection>
                ) : null}
                <PanelSection title="Environments" note="Keep projects that run, or do not run, in an environment.">
                  {environments.map((env) => (
                    <FilterField key={env.id} label={env.name}>
                      <TogglePills
                        label={`Projects in ${env.name}`}
                        options={[
                          { value: "deployed", label: "Deployed" },
                          { value: "missing", label: "Not deployed" },
                        ]}
                        selected={presence[env.id] ? [presence[env.id]!] : []}
                        onChange={(values) => {
                          const picked = values.find((v) => v !== presence[env.id]) as Presence | undefined;
                          setEnvPresence(env.id, picked ?? "any");
                        }}
                      />
                    </FilterField>
                  ))}
                </PanelSection>
                <PanelSection title="Builds">
                  <div className="sm:col-span-2">
                    <Checkbox checked={driftOnly} onChange={setDriftOnly} label="Only projects not on the same build everywhere" />
                  </div>
                </PanelSection>
              </>
            }
          />

          <Card>
            {rows.length === 0 ? (
              <EmptyState
                title={summary.projects === 0 ? "No projects yet" : "No projects match"}
                hint={summary.projects === 0 ? "Projects appear here when their first build is uploaded." : "Try a shorter search, or clear the filters."}
              />
            ) : (
              <TableWrap>
                <Table>
                  <thead>
                    <tr>
                      <Th
                        minWidth={NAME_COLUMN_MIN_WIDTH}
                        sorted={nameOrder}
                        onSort={() => setNameOrder((o) => (o === "asc" ? "desc" : "asc"))}
                      >
                        Project
                      </Th>
                      {environments.map((env, i) => (
                        <Th key={env.id} minWidth="230px" className="border-l border-border-base">
                          <span className="inline-flex items-center gap-1.5">
                            <span className="text-text-faint nums">{i + 1}.</span>
                            {env.name}
                            {env.isProduction && !/prod/i.test(env.name) ? <Badge tone="danger">production</Badge> : null}
                          </span>
                        </Th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((project) => (
                      <ProjectRow
                        key={project.projectId}
                        project={project}
                        environments={environments}
                        envById={envById}
                        scanning={data.vulnerabilityScanningEnabled}
                        onOpen={open}
                      />
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            )}
          </Card>

          <Legend />
        </>
      ) : null}
    </div>
  );
}

function Stat({ label, value, tone, hint }: { label: string; value: number; tone?: "warn" | "danger"; hint?: string }) {
  const colour = tone === "danger" ? "text-danger" : tone === "warn" ? "text-warn" : "text-text-base";
  return (
    <div className="rounded-md border border-border-base bg-bg-raised px-4 py-3" title={hint}>
      <div className={`text-2xl font-semibold nums ${colour}`}>{formatNumber(value)}</div>
      <div className="mt-0.5 text-xs text-text-muted">{label}</div>
    </div>
  );
}

function ProjectRow({
  project,
  environments,
  envById,
  scanning,
  onOpen,
}: {
  project: ProjectMatrixRow;
  environments: OverviewEnvironment[];
  envById: Map<string, OverviewEnvironment>;
  scanning: boolean;
  onOpen: (cell: ProjectMatrixCell) => void;
}) {
  const byEnv = new Map(project.cells.map((c) => [c.environmentId, c]));
  return (
    <tr className="align-top hover:bg-bg-subtle/40">
      {/* A plain cell: the squads go on their own line under the name, which Td would put beside it. */}
      <td className="border-b border-border-base px-3 py-2 align-top text-sm">
        <div className="whitespace-nowrap">
          <Link
            to={`/projects/${project.projectId}`}
            className="font-medium text-accent hover:underline"
            title="This project in every environment, with its findings listed once"
          >
            {project.name}
          </Link>
        </div>
        <div className="mt-0.5 text-[11px] text-text-faint">{project.squads.length > 0 ? project.squads.join(", ") : "No squad"}</div>
      </td>
      {environments.map((env) => {
        const cell = byEnv.get(env.id);
        return (
          <td key={env.id} className="border-b border-l border-border-base p-1.5 align-top">
            {cell ? (
              <BuildCell
                cell={cell}
                previous={cell.previousEnvironmentId ? byEnv.get(cell.previousEnvironmentId) ?? null : null}
                previousName={cell.previousEnvironmentId ? envById.get(cell.previousEnvironmentId)?.name ?? "" : ""}
                projectId={project.projectId}
                scanning={scanning}
                onOpen={() => onOpen(cell)}
              />
            ) : (
              <div className="px-2 py-2 text-[11px] text-text-faint">Not deployed</div>
            )}
          </td>
        );
      })}
    </tr>
  );
}


/**
 * Coverage and freshness, per environment: what runs there, when it last received a build, which
 * projects are missing from it, and which of its builds are stale. An environment whose newest
 * build is old has usually lost its pipeline, not gone quiet.
 */
/**
 * One small tile per environment: how many projects run there, and how many are missing or
 * stale. The names behind those counts open under the tiles on a click, so the card stays one
 * line high however many projects there are.
 */
function CoveragePanel({
  projects,
  environments,
  onShowMissing,
}: {
  projects: ProjectMatrixRow[];
  environments: OverviewEnvironment[];
  onShowMissing: (envId: string) => void;
}) {
  const [openId, setOpenId] = useState<string | null>(null);
  const columns = useMemo(
    () =>
      environments.map((env) => {
        const cells = projects.flatMap((p) => p.cells.filter((c) => c.environmentId === env.id).map((c) => ({ project: p, cell: c })));
        const last = cells.reduce<string | null>((max, { cell }) => (cell.lastScanAt && (!max || cell.lastScanAt > max) ? cell.lastScanAt : max), null);
        const deployed = new Set(cells.map(({ project }) => project.projectId));
        const live = cells.filter(({ cell }) => cell.status !== "inactive");
        return {
          env,
          deployed: deployed.size,
          last,
          quiet: live.length > 0 && live.every(({ cell }) => cell.stale),
          missing: projects.filter((p) => !deployed.has(p.projectId)).map((p) => p.name),
          stale: live.filter(({ cell }) => cell.stale).map(({ project, cell }) => ({ name: project.name, at: cell.lastScanAt })),
        };
      }),
    [projects, environments],
  );
  if (projects.length === 0) return null;
  const opened = columns.find((c) => c.env.id === openId) ?? null;
  return (
    <Card className="mb-4 overflow-hidden">
      <div className="flex items-baseline gap-2 px-4 pt-2.5 pb-1.5">
        <h2 className="text-xs font-semibold text-text-base">Coverage and freshness</h2>
        <span className="text-[11px] text-text-faint">Click an environment for the projects behind the numbers.</span>
      </div>
      <div className="grid gap-px border-t border-border-base bg-border-base md:grid-cols-[repeat(auto-fit,minmax(200px,1fr))]">
        {columns.map((c) => {
          const active = c.env.id === openId;
          const attention = c.missing.length + c.stale.length > 0;
          return (
            <button
              key={c.env.id}
              type="button"
              aria-expanded={active}
              onClick={() => setOpenId(active ? null : c.env.id)}
              className={`flex items-center justify-between gap-2 px-4 py-2.5 text-left text-xs ${
                active ? "bg-accent-subtle" : "bg-bg-raised hover:bg-bg-subtle"
              }`}
            >
              <span className="min-w-0">
                <span className="flex items-center gap-1.5">
                  <span className="truncate text-sm font-semibold text-text-base">{c.env.name}</span>
                  {c.quiet ? (
                    <Badge tone="warn" title="Every build here is stale: check that the pipeline still uploads to this environment.">
                      no recent builds
                    </Badge>
                  ) : null}
                </span>
                <span className="mt-0.5 block text-text-muted nums">
                  {formatNumber(c.deployed)} of {formatNumber(projects.length)} projects
                  {attention ? (
                    <span className="text-warn">
                      {" · "}
                      {[
                        c.missing.length > 0 ? `${formatNumber(c.missing.length)} missing` : null,
                        c.stale.length > 0 ? `${formatNumber(c.stale.length)} stale` : null,
                      ]
                        .filter(Boolean)
                        .join(", ")}
                    </span>
                  ) : (
                    <span className="text-ok"> · all current</span>
                  )}
                </span>
              </span>
              <span aria-hidden="true" className={`shrink-0 text-text-faint transition-transform ${active ? "rotate-180" : ""}`}>
                ▾
              </span>
            </button>
          );
        })}
      </div>
      {opened ? (
        <div className="grid gap-4 border-t border-border-base bg-bg-subtle/40 px-4 py-3 text-xs md:grid-cols-[1fr_1fr_auto]">
          <CoverageList
            label={`Not deployed to ${opened.env.name}`}
            tone="neutral"
            items={opened.missing.map((name) => ({ key: name, text: name }))}
            none="Every project runs here"
          />
          <CoverageList
            label="Stale builds"
            tone="warn"
            items={opened.stale.map((s) => ({ key: s.name, text: s.name, detail: s.at ? formatRelative(s.at) : "never scanned" }))}
            none="None"
          />
          <div className="flex flex-col items-start gap-1.5 text-text-muted md:items-end">
            <span className="nums">{opened.last ? `Last build ${formatRelative(opened.last)}` : "No builds yet"}</span>
            {opened.missing.length > 0 ? (
              <button type="button" onClick={() => onShowMissing(opened.env.id)} className="text-accent hover:underline">
                Show only the missing projects in the table
              </button>
            ) : null}
          </div>
        </div>
      ) : null}
    </Card>
  );
}

function CoverageList({
  label,
  tone,
  items,
  none,
}: {
  label: string;
  tone: "neutral" | "warn";
  items: Array<{ key: string; text: string; detail?: string }>;
  none: string;
}) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1.5 text-[11px] font-semibold tracking-wide text-text-faint uppercase">
        {label}
        {items.length > 0 ? <Badge tone={tone}>{items.length}</Badge> : null}
      </div>
      {items.length === 0 ? (
        <div className="mt-1 text-text-faint">{none}</div>
      ) : (
        // A long list scrolls inside the panel instead of pushing the table down.
        <ul className="mt-1 max-h-40 space-y-0.5 overflow-y-auto pr-2">
          {items.map((i) => (
            <li key={i.key} className="flex items-baseline justify-between gap-2">
              <span className="truncate text-text-base">{i.text}</span>
              {i.detail ? <span className="shrink-0 text-text-faint">{i.detail}</span> : null}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
