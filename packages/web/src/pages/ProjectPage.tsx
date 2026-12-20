import { AdvisoryId } from "../components/AdvisoryId.tsx";
import { projectHref } from "../lib/projectPaths.ts";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import type { OverviewEnvironment, ProjectFinding, ProjectFindingState } from "@sbom/shared";
import { BuildCell, Legend, promotionPath } from "../components/ProjectBuilds.tsx";
import { SeverityBadge } from "../components/Severity.tsx";
import {
  Badge,
  MaliciousBadge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  PageHeader,
  Select,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "../components/ui.tsx";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";
import { ALL_ENVIRONMENTS_PATH } from "../environments/EnvironmentSwitcher.tsx";
import { formatNumber } from "../lib/format.ts";
import { useProjectDetail } from "../lib/queries.ts";
import { RepositoryStateBadge } from "../components/RepositoryFinder.tsx";

type StateFilter = "all" | ProjectFindingState;

/**
 * One project across its environments: the build in each, and every open finding listed once
 * with where it stands. "Fixed, waiting to deploy" comes first: the fix already exists in an earlier
 * stage, so it is the cheapest risk to remove.
 */
export function ProjectPage() {
  const { id } = useParams<{ id: string }>();
  const detail = useProjectDetail(id);
  const { select } = useEnvironment();
  const navigate = useNavigate();
  const [filter, setFilter] = useState<StateFilter>("all");

  const data = detail.data;
  const environments = data?.environments ?? [];
  const deployed = useMemo(
    () => environments.filter((e) => data?.project.cells.some((c) => c.environmentId === e.id)),
    [environments, data],
  );
  const downstream = deployed[deployed.length - 1];
  const [from, setFrom] = useState<string | null>(null);
  const [to, setTo] = useState<string | null>(null);
  const compareFrom = from ?? deployed[deployed.length - 2]?.id ?? null;
  const compareTo = to ?? downstream?.id ?? null;

  if (detail.isLoading) return <LoadingBlock label="Loading the project" />;
  if (detail.error || !data) {
    return (
      <div className="mx-auto max-w-[1600px] px-5 py-6">
        <ErrorBanner error={detail.error} onRetry={() => void detail.refetch()} />
      </div>
    );
  }

  const { project, findings } = data;
  const byEnv = new Map(project.cells.map((c) => [c.environmentId, c]));
  const envName = (envId: string) => environments.find((e) => e.id === envId)?.name ?? "";
  const counts = {
    "fixed-not-deployed": findings?.filter((f) => f.state === "fixed-not-deployed").length ?? 0,
    everywhere: findings?.filter((f) => f.state === "everywhere").length ?? 0,
    "not-yet-downstream": findings?.filter((f) => f.state === "not-yet-downstream").length ?? 0,
  };
  const shown = (findings ?? []).filter((f) => filter === "all" || f.state === filter);

  return (
    <div className="mx-auto max-w-[1600px] px-5 py-6">
      <div className="mb-2 text-xs">
        <Link to={ALL_ENVIRONMENTS_PATH} className="text-accent hover:underline">
          ← Environments overview
        </Link>
      </div>
      <PageHeader
        title={project.name}
        subtitle={
          <>
            {project.squads.length > 0 ? `${project.squads.join(", ")} · ` : ""}
            Deployed to {formatNumber(deployed.length)} of {formatNumber(environments.length)} environments. Each column is
            that environment's current build.
            {data.repositories.length > 0 ? (
              <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="text-text-faint">{data.repositories.length === 1 ? "Repository" : "Repositories"}</span>
                {data.repositories.map((r) => (
                  <span key={r.id} className="inline-flex items-center">
                    <a href={r.webUrl} target="_blank" rel="noreferrer" title={r.serverName} className="text-accent hover:underline">
                      {r.path} ↗
                    </a>
                    <RepositoryStateBadge state={r.state} />
                  </span>
                ))}
              </span>
            ) : null}
          </>
        }
      />

      <Card className="mb-4">
        <div className="grid gap-px bg-border-base md:grid-cols-[repeat(auto-fit,minmax(240px,1fr))]">
          {environments.map((env, i) => {
            const cell = byEnv.get(env.id);
            const previous = cell?.previousEnvironmentId ? byEnv.get(cell.previousEnvironmentId) ?? null : null;
            return (
              <div key={env.id} className="bg-bg-raised p-2">
                <div className="flex items-center gap-1.5 px-2 pt-1 text-[11px] font-semibold tracking-wide text-text-muted uppercase">
                  <span className="text-text-faint nums">{i + 1}.</span>
                  {env.name}
                  {env.isProduction && !/prod/i.test(env.name) ? <Badge tone="danger">production</Badge> : null}
                </div>
                {cell ? (
                  <BuildCell
                    cell={cell}
                    previous={previous}
                    previousName={cell.previousEnvironmentId ? envName(cell.previousEnvironmentId) : ""}
                    projectId={project.projectId}
                    scanning={findings !== null}
                    onOpen={() => {
                      navigate(projectHref(cell));
                    }}
                  />
                ) : (
                  <div className="px-2 py-2 text-[11px] text-text-faint">Not deployed</div>
                )}
              </div>
            );
          })}
        </div>
        {deployed.length >= 2 ? (
          <div className="flex flex-wrap items-center gap-2 border-t border-border-base px-4 py-3 text-sm">
            <span className="text-text-muted">What would deploying the build from</span>
            <div className="w-[170px]">
              <Select ariaLabel="Deploy from" value={compareFrom ?? ""} onChange={setFrom} options={envOptions(deployed)} />
            </div>
            <span className="text-text-muted">to</span>
            <div className="w-[170px]">
              <Select ariaLabel="Deploy to" value={compareTo ?? ""} onChange={setTo} options={envOptions(deployed)} />
            </div>
            <span className="text-text-muted">change?</span>
            <Button
              size="sm"
              variant="primary"
              disabled={!compareFrom || !compareTo || compareFrom === compareTo}
              onClick={() => navigate(promotionPath(project.projectId, compareFrom!, compareTo!))}
            >
              Compare
            </Button>
          </div>
        ) : null}
      </Card>
      <Legend />

      <Card className="mt-4">
        <div className="border-b border-border-base px-4 py-3">
          <h2 className="text-sm font-semibold text-text-base">Findings, listed once</h2>
          <p className="mt-0.5 text-xs text-text-muted">
            Every open finding in any environment's current build, with the environments that still have it. Accepted risks
            are left out.
          </p>
        </div>
        {findings === null ? (
          <EmptyState title="Vulnerability scanning is off" hint="Findings appear here once scanning is turned on." />
        ) : findings.length === 0 ? (
          <EmptyState title="No open findings" hint="No environment's current build has an open finding." />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 border-b border-border-base px-4 py-2.5">
              <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>
                All {formatNumber(findings.length)}
              </FilterChip>
              <FilterChip active={filter === "fixed-not-deployed"} onClick={() => setFilter("fixed-not-deployed")}>
                Fixed, waiting to deploy {formatNumber(counts["fixed-not-deployed"])}
              </FilterChip>
              <FilterChip active={filter === "everywhere"} onClick={() => setFilter("everywhere")}>
                In every environment {formatNumber(counts.everywhere)}
              </FilterChip>
              <FilterChip active={filter === "not-yet-downstream"} onClick={() => setFilter("not-yet-downstream")}>
                Not in {downstream?.name ?? "the last stage"} yet {formatNumber(counts["not-yet-downstream"])}
              </FilterChip>
            </div>
            <TableWrap>
              <Table>
                <thead>
                  <tr>
                    <Th>Vulnerability</Th>
                    <Th width="100px">Severity</Th>
                    <Th width="90px">Where</Th>
                    <Th>Package</Th>
                    {deployed.map((env) => (
                      <Th key={env.id}>{env.name}</Th>
                    ))}
                    <Th width="240px">Status</Th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((f) => (
                    <FindingRow key={f.vulnerabilityId} finding={f} deployed={deployed} downstream={downstream} envName={envName} />
                  ))}
                </tbody>
              </Table>
            </TableWrap>
          </>
        )}
      </Card>
    </div>
  );
}

function envOptions(environments: OverviewEnvironment[]) {
  return environments.map((e) => ({ value: e.id, label: e.name }));
}

function FilterChip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded-full border px-3 py-1 text-xs nums ${
        active ? "border-accent bg-accent-subtle font-medium text-accent" : "border-border-strong text-text-muted hover:bg-bg-subtle"
      }`}
    >
      {children}
    </button>
  );
}

function FindingRow({
  finding: f,
  deployed,
  downstream,
  envName,
}: {
  finding: ProjectFinding;
  deployed: OverviewEnvironment[];
  downstream: OverviewEnvironment | undefined;
  envName: (id: string) => string;
}) {
  const fixedIn = deployed.filter((e) => !f.presentIn.includes(e.id)).map((e) => e.name);
  // Usually one package everywhere; the environment columns then show only its version.
  const packageName = f.packages[0]?.name ?? "";
  return (
    <Tr>
      <Td>
        <div>
          <AdvisoryId id={f.vulnerabilityId} aliases={f.aliases} />
          {f.malicious ? (
            <span className="ml-1.5">
              <MaliciousBadge />
            </span>
          ) : null}
          {f.knownExploited ? (
            <span className="ml-1.5">
              <Badge tone="danger" title="Listed as exploited in real attacks">
                exploited
              </Badge>
            </span>
          ) : null}
        </div>
        {f.summary ? <div className="mt-0.5 text-[11px] text-text-faint">{f.summary}</div> : null}
      </Td>
      <Td>
        <SeverityBadge severity={f.severity} />
      </Td>
      <Td className="text-xs text-text-muted">{f.side === "os" ? "Image" : "App"}</Td>
      <Td className="font-mono text-xs">{packageName}</Td>
      {deployed.map((env) => {
        const pkg = f.packages.find((p) => p.environmentId === env.id);
        return (
          <Td key={env.id} className="text-xs">
            {pkg ? (
              <span className="font-mono text-danger" title={`${envName(env.id)} has it in ${pkg.name}@${pkg.version ?? "?"}`}>
                {pkg.name === packageName ? pkg.version ?? "?" : `${pkg.name}@${pkg.version ?? "?"}`}
              </span>
            ) : (
              <span className="text-ok">✓ fixed</span>
            )}
          </Td>
        );
      })}
      <Td>
        {f.state === "fixed-not-deployed" ? (
          <Badge tone="warn" title={`Fixed in ${fixedIn.join(", ")}; deploy that build to fix it in ${downstream?.name ?? "the last stage"}.`}>
            fixed in {fixedIn[fixedIn.length - 1]}, waiting to deploy
          </Badge>
        ) : f.state === "not-yet-downstream" ? (
          <Badge tone="neutral" title={`Deploying as it is would bring it into ${downstream?.name ?? "the last stage"}.`}>
            not in {downstream?.name} yet
          </Badge>
        ) : (
          <Badge tone="danger">everywhere</Badge>
        )}
      </Td>
    </Tr>
  );
}
