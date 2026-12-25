import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  PROJECT_STATUS_LABELS,
  type ActionPlanResponse,
  type ModuleActionPlanItem,
  type ProjectStatus,
  type Urgency,
} from "@sbom/shared";
import { MajorUpgradeBadge } from "./ScannerSources.tsx";
import { useActionPlan } from "../lib/queries.ts";
import { formatDayMonthYear, formatRelative, formatDayMonthYearTime } from "../lib/format.ts";

function formatDate(iso: string | undefined): string {
  return iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";
}
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, type BadgeTone } from "./ui.tsx";

const STATUS_TONE: Record<ProjectStatus, BadgeTone> = {
  "fix-now": "danger",
  "kev-without-fix": "danger",
  "fix-soon": "warn",
  "no-recent-build": "neutral",
  "nothing-to-do": "ok",
};

export function ProjectStatusBadge({ status }: { status: ProjectStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{PROJECT_STATUS_LABELS[status]}</Badge>;
}

const URGENCY_LABEL: Record<Urgency, string> = {
  now: "Fix now",
  soon: "Fix soon",
  later: "When convenient",
  none: "Waiting for a fix",
};
const URGENCY_TONE: Record<Urgency, BadgeTone> = { now: "danger", soon: "warn", later: "info", none: "neutral" };

/** The lines without a fix say what they are; the others say how soon. */
function badgeOf(item: Pick<ModuleActionPlanItem, "kind" | "urgency">): { label: string; tone: BadgeTone } {
  if (item.kind === "kev-no-fix") return { label: "KEV without a fix", tone: "danger" };
  if (item.kind === "decision") return { label: "Needs a decision", tone: "warn" };
  return { label: URGENCY_LABEL[item.urgency], tone: URGENCY_TONE[item.urgency] };
}
/** Nothing to upgrade: the line opens the list it speaks about instead. */
const WITHOUT_FIX: ReadonlySet<ModuleActionPlanItem["kind"]> = new Set(["kev-no-fix", "decision", "no-fix"]);
const SHOWN_AS: Partial<Record<ModuleActionPlanItem["kind"], string>> = { "kev-no-fix": "v-show=decision&v-knownExploited=true", decision: "v-show=decision", "no-fix": "v-show=waiting" };

const SIZE_LABEL: Record<NonNullable<ModuleActionPlanItem["size"]>, string> = {
  patch: "Small step: a patch release",
  minor: "Small step: a minor release",
  major: "Major upgrade: may need code changes",
  rebuild: "New runtime image release, no code change",
  unknown: "Version change of unknown size",
};

/** The whole plan as plain text, for a ticket or a chat message. */
export function planAsText(plan: ActionPlanResponse): string {
  const lines = [`Action plan for ${plan.name}: ${PROJECT_STATUS_LABELS[plan.status]}`, plan.reason, ""];
  if (plan.checking) lines.push("The versions below are still being checked and may change.", "");
  plan.items.forEach((item, i) => {
    lines.push(`${i + 1}. [${badgeOf(item).label}${item.late ? ", LATE" : ""}] ${item.title}`);
    if (item.dueAt) lines.push(`   Due ${item.dueAt.slice(0, 10)} (${item.dueRule})`);
    lines.push(`   ${item.reason}`);
    if (item.size) lines.push(`   ${SIZE_LABEL[item.size]}`);
    if (item.where) lines.push(`   Where: ${item.where}`);
    if (item.copyLine) lines.push(`   ${item.copyLine}`);
    lines.push("");
  });
  return lines.join("\n").trimEnd() + "\n";
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="sm"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? "Copied" : label}
    </Button>
  );
}

/**
 * A project's action plan: one line per thing to do, most urgent first. The full vulnerability
 * list stays one click away.
 */
export function ActionPlanPanel({ projectId, onShowAll }: { projectId: string; onShowAll: () => void }) {
  // The previous visit as the first answer gave it; later refreshes keep measuring from there.
  const [since, setSince] = useState<string | null | undefined>(undefined);
  const { data, isLoading, error, refetch } = useActionPlan(projectId, since);
  useEffect(() => {
    if (since === undefined && data) setSince(data.previousVisitAt);
  }, [data, since]);
  if (isLoading) return <LoadingBlock label="Loading the action plan" />;
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!data) return null;

  // Steps that clear vulnerabilities: malware lines clear none, and are counted apart.
  const todo = data.items.filter((i) => !WITHOUT_FIX.has(i.kind) && i.kind !== "malicious" && i.clears > 0);
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            Action plan <ProjectStatusBadge status={data.status} />
          </span>
        }
        hint={
          data.reason +
          (data.lastBuildAt ? ` Last build ${formatDayMonthYearTime(data.lastBuildAt)}.` : "") +
          (data.counts.newSinceVisit > 0
            ? ` ${data.counts.newSinceVisit} new since your last visit (${formatRelative(data.previousVisitAt!)}).`
            : "") +
          (data.canAcceptRisk ? " You can accept a risk on this project from its vulnerability list." : "")
        }
        actions={
          <>
            {data.items.length > 0 ? <CopyButton text={planAsText(data)} label="Copy plan as text" /> : null}
            <Button size="sm" variant="ghost" onClick={onShowAll}>
              See all {data.counts.total} vulnerabilities →
            </Button>
          </>
        }
      />
      {data.checking ? (
        <p className="border-b border-border-base px-4 py-2 text-xs text-text-muted" role="status">
          Checking the recommended versions against the vulnerability database. They may still change; this updates by itself.
        </p>
      ) : null}
      {data.items.length === 0 ? (
        <EmptyState title="Nothing to do" hint={data.reason} />
      ) : (
        <ol className="divide-y divide-border-base">
          {data.items.map((item, index) => (
            <li
              key={`${item.moduleId}:${item.key}`}
              className={`px-4 py-3 ${item.kind === "no-fix" ? "bg-bg-subtle" : item.kind === "malicious" ? "bg-danger-subtle" : ""}`}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="nums w-5 text-sm text-text-faint">{item.kind === "no-fix" ? "" : `${index + 1}.`}</span>
                {item.kind === "malicious" ? (
                  <Badge tone="danger">Malware</Badge>
                ) : (
                  <Badge tone={badgeOf(item).tone}>{badgeOf(item).label}</Badge>
                )}
                <span className="min-w-0 text-sm font-medium break-words text-text-base">{item.title}</span>
                {item.majorUpgrade ? <MajorUpgradeBadge /> : null}
                {SHOWN_AS[item.kind] ? (
                  <Link to={`?tab=vulnerabilities&${SHOWN_AS[item.kind]}`} className="text-xs text-accent hover:underline">
                    show them
                  </Link>
                ) : null}
                {item.kind === "malicious" ? (
                  <Link to="?tab=malicious" className="text-xs text-accent hover:underline">
                    details
                  </Link>
                ) : null}
                {item.kind === "upgrade" && item.packageName && item.packageEcosystem ? (
                  <Link
                    to={`/packages/${encodeURIComponent(item.packageEcosystem)}/${encodeURIComponent(item.packageName)}`}
                    className="text-xs text-accent hover:underline"
                  >
                    package page
                  </Link>
                ) : null}
                {item.isNew ? (
                  <Badge tone="info" title="Appeared after your previous visit to this project.">
                    New
                  </Badge>
                ) : null}
                {item.late ? (
                  <Badge tone="danger" title={`Target date ${formatDate(item.dueAt)} (${item.dueRule}).`}>
                    Late
                  </Badge>
                ) : null}
                {item.size && item.size !== "unknown" && !item.majorUpgrade ? (
                  <span className="text-xs text-text-muted">· {SIZE_LABEL[item.size]}</span>
                ) : null}
              </div>
              {item.dueAt ? (
                <div className={`mt-1 pl-7 text-xs ${item.late ? "font-medium text-danger" : "text-text-muted"}`}>
                  {item.late ? "Was due" : "Due"} {formatDate(item.dueAt)}: {item.dueRule}, counted from when it was first
                  seen in this project.
                </div>
              ) : null}
              <div className="mt-1 pl-7 text-sm text-text-muted">{item.reason}</div>
              {item.where ? <div className="mt-1 pl-7 text-xs text-text-muted">Where: {item.where}</div> : null}
              {item.copyLine ? (
                <div className="mt-2 flex items-center gap-2 pl-7">
                  <code className="min-w-0 flex-1 overflow-x-auto rounded bg-bg-subtle px-2 py-1 font-mono text-xs text-text-base">
                    {item.copyLine}
                  </code>
                  <CopyButton text={item.copyLine} />
                </div>
              ) : null}
            </li>
          ))}
        </ol>
      )}
      {todo.length > 0 ? (
        <p className="border-t border-border-base px-4 py-2 text-xs text-text-faint">
          {todo.length} {todo.length === 1 ? "step clears" : "steps clear"}{" "}
          {todo.reduce((n, i) => n + i.clears, 0)} of the {data.counts.total} vulnerabilities in the current build.
          Accepted risks are left out.
        </p>
      ) : null}
    </Card>
  );
}
