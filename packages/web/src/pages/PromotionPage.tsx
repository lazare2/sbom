import { AdvisoryId } from "../components/AdvisoryId.tsx";
import { Link, useParams, useSearchParams } from "react-router";
import type { PromotionDiff, PromotionFindingRef, PromotionSide, ScanDiff } from "@sbom/shared";
import { DiffView } from "../components/DiffView.tsx";
import { KevBadge, SeverityBadge } from "../components/Severity.tsx";
import {
    Card,
  CardHeader,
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
import { formatDateTime, formatNumber, shortSha, formatDayMonthYearTime } from "../lib/format.ts";
import { useProjectDetail, usePromotionDiff } from "../lib/queries.ts";

/**
 * What deploying one environment's build to another would change: the target's current build
 * against the incoming one. Findings first (what the deployment fixes and what it brings in), then
 * the package changes behind them.
 */
export function PromotionPage() {
  const { id } = useParams<{ id: string }>();
  const [params, setParams] = useSearchParams();
  const from = params.get("from");
  const to = params.get("to");
  const project = useProjectDetail(id);
  const diff = usePromotionDiff(id, from, to);

  const deployed = (project.data?.environments ?? []).filter((e) => project.data?.project.cells.some((c) => c.environmentId === e.id));
  const options = deployed.map((e) => ({ value: e.id, label: e.name }));
  const setSide = (key: "from" | "to", value: string) => {
    const next = new URLSearchParams(params);
    next.set(key, value);
    setParams(next, { replace: true });
  };
  const d = diff.data;

  return (
    <div className="mx-auto max-w-[1600px] px-5 py-6">
      <div className="mb-2 text-xs">
        <Link to={`/projects/${id}`} className="text-accent hover:underline">
          ← {project.data?.project.name ?? "Project"}
        </Link>
      </div>
      <PageHeader
        title={d ? `Deploy ${d.project.name}: ${d.incoming.environmentName} → ${d.current.environmentName}` : "Deploy"}
        subtitle="What would change if the build from the first environment were deployed to the second."
        actions={
          options.length >= 2 ? (
            <div className="flex items-center gap-2 text-sm">
              <div className="w-[160px]">
                <Select ariaLabel="Deploy from" value={from ?? ""} onChange={(v) => setSide("from", v)} options={options} />
              </div>
              <span className="text-text-muted">→</span>
              <div className="w-[160px]">
                <Select ariaLabel="Deploy to" value={to ?? ""} onChange={(v) => setSide("to", v)} options={options} />
              </div>
            </div>
          ) : null
        }
      />

      {from && to && from === to ? (
        <EmptyState title="Choose two different environments" hint="A build compared with itself has nothing to show." />
      ) : diff.isLoading ? (
        <LoadingBlock label="Comparing the two builds" />
      ) : diff.error ? (
        <ErrorBanner error={diff.error} onRetry={() => void diff.refetch()} />
      ) : d ? (
        <>
          <div className="mb-4 grid gap-3 md:grid-cols-2">
            <SideCard label="Runs now" side={d.current} />
            <SideCard label="Would arrive" side={d.incoming} />
          </div>

          {d.sameBuild ? (
            <div className="mb-4 rounded-md border border-ok/40 bg-ok/10 px-4 py-3 text-sm text-text-base">
              {d.current.environmentName} already runs the same build as {d.incoming.environmentName}: nothing to deploy.
            </div>
          ) : null}

          {d.findings ? (
            <div className="mb-4 grid gap-4 lg:grid-cols-2">
              <FindingsCard
                title={`Fixed by this deployment (${formatNumber(d.findings.fixed.length)})`}
                hint={`In ${d.current.environmentName} now, gone with the build from ${d.incoming.environmentName}.`}
                empty="The deployment fixes nothing."
                tone="ok"
                findings={d.findings.fixed}
              />
              <FindingsCard
                title={`Introduced by this deployment (${formatNumber(d.findings.introduced.length)})`}
                hint={`Not in ${d.current.environmentName} now, arriving with the build from ${d.incoming.environmentName}.`}
                empty="The deployment brings in no new finding."
                tone="danger"
                findings={d.findings.introduced}
              />
              <div className="text-xs text-text-muted lg:col-span-2">
                {formatNumber(d.findings.unchanged)} findings are in both builds and stay as they are. Accepted risks are left out.
                {d.findings.newlyVisible.length > 0
                  ? ` ${formatNumber(d.findings.newlyVisible.length)} more ${d.findings.newlyVisible.length === 1 ? "is" : "are"} newly visible: only the arriving build had its source checked, so they may already run in ${d.current.environmentName}.`
                  : ""}
                {d.findings.notChecked > 0
                  ? ` ${formatNumber(d.findings.notChecked)} in source packages cannot be compared: the arriving build's source was not checked.`
                  : ""}
              </div>
            </div>
          ) : null}

          <DiffView diff={asScanDiff(d)} promotion={{ from: d.incoming.environmentName, to: d.current.environmentName }} />
        </>
      ) : (
        <EmptyState title="Choose two environments" hint="Pick the environment to deploy from and the one to deploy to." />
      )}
    </div>
  );
}

/** The package half in the shape the build diff view takes: current build → incoming build. */
function asScanDiff(d: PromotionDiff): ScanDiff {
  const ref = (s: PromotionSide) => ({ id: s.scan.id, createdAt: s.scan.createdAt, commitSha: s.scan.commitSha, buildNumber: s.scan.buildNumber });
  return {
    instanceId: d.current.instanceId,
    fromScan: ref(d.current),
    toScan: ref(d.incoming),
    added: d.packages.added,
    removed: d.packages.removed.map((c) => ({ ...c, lastSeenScanId: d.current.scan.id, lastSeenAt: d.current.scan.createdAt, lastSeenBuildNumber: null })),
    changed: d.packages.changed,
    unchangedCount: d.packages.unchangedCount,
    newlyVisible: d.packages.newlyVisible,
    notChecked: d.packages.notChecked,
    truncated: d.packages.truncated,
  };
}

function versionLabel(side: PromotionSide): string {
  const ref = side.scan.imageRef ?? "";
  const tag = ref.lastIndexOf(":") > ref.lastIndexOf("/") ? ref.slice(ref.lastIndexOf(":") + 1) : "";
  if (tag) return tag;
  if (side.scan.buildNumber) return `#${side.scan.buildNumber}`;
  return side.scan.commitSha ? shortSha(side.scan.commitSha) : "unlabelled";
}

function SideCard({ label, side }: { label: string; side: PromotionSide }) {
  return (
    <Card className="px-4 py-3">
      <div className="text-[11px] font-semibold tracking-wide text-text-faint uppercase">
        {label} · {side.environmentName}
      </div>
      <div className="mt-1 font-mono text-base font-medium text-text-base">{versionLabel(side)}</div>
      <div className="mt-0.5 flex flex-wrap gap-x-3 text-xs text-text-muted">
        <span title={formatDateTime(side.scan.createdAt)}>built {formatDayMonthYearTime(side.scan.createdAt)}</span>
        {side.scan.commitSha ? <span className="font-mono">{shortSha(side.scan.commitSha)}</span> : null}
        <Link to={`/scans/${side.scan.id}`} className="text-accent hover:underline">
          Open the build
        </Link>
      </div>
    </Card>
  );
}

function FindingsCard({
  title,
  hint,
  empty,
  tone,
  findings,
}: {
  title: string;
  hint: string;
  empty: string;
  tone: "ok" | "danger";
  findings: PromotionFindingRef[];
}) {
  return (
    <Card>
      <CardHeader title={<span className={tone === "ok" ? "text-ok" : "text-danger"}>{title}</span>} hint={hint} />
      {findings.length === 0 ? (
        <div className="px-4 py-3 text-xs text-text-faint">{empty}</div>
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th>Vulnerability</Th>
                <Th width="100px">Severity</Th>
                <Th width="120px">Where</Th>
                <Th>Package</Th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <Tr key={f.vulnerabilityId}>
                  <Td>
                    <AdvisoryId id={f.vulnerabilityId} aliases={f.aliases} />
                    {f.knownExploited ? (
                      <span className="ml-1.5">
                        <KevBadge />
                      </span>
                    ) : null}
                  </Td>
                  <Td>
                    <SeverityBadge severity={f.severity} />
                  </Td>
                  <Td className="text-xs text-text-muted">{f.side === "os" ? "Runtime image" : "Application"}</Td>
                  <Td className="font-mono text-xs">{f.package}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </Card>
  );
}
