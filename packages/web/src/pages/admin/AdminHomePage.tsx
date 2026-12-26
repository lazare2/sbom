import { Link } from "react-router";
import {
  useAccessRequests,
  useApiErrorSummary,
  useDashboardStats,
  useMaliciousStatus,
  useVulnStatus,
  useVulnSuppressions,
} from "../../lib/queries.ts";
import { useCandidates } from "../../lib/directory.ts";
import { useRepositoryCheck } from "../../lib/repositories.ts";
import { useTokenNotices } from "../../lib/repository-look.ts";
import { useRepositoryPackagesNotices } from "../../lib/repository-packages.ts";
import { Card, CardHeader } from "../../components/ui.tsx";
import { formatDayMonthYear, formatNumber, formatRelative } from "../../lib/format.ts";

type Tone = "act" | "warn" | "ok";

interface Item {
  key: string;
  label: string;
  /** The number or state, shown large. */
  value: string;
  detail: string;
  tone: Tone;
  to: string;
}

const DOT: Record<Tone, string> = { act: "bg-danger", warn: "bg-warn", ok: "bg-ok" };

/**
 * Admin home: the queues an administrator works through, each with a link to where it is
 * handled. Things that need someone come first; the rest are listed as fine, so an empty
 * queue is visibly checked rather than missing.
 */
export function AdminHomePage() {
  const stats = useDashboardStats();
  const access = useAccessRequests("pending");
  const errors = useApiErrorSummary();
  const vuln = useVulnStatus();
  const malicious = useMaliciousStatus();
  const adWaiting = useCandidates(false);
  const gitlab = useRepositoryCheck();
  const risks = useVulnSuppressions();
  const tokens = useTokenNotices();
  const inRepositories = useRepositoryPackagesNotices();

  const items: Item[] = [];
  const apps = stats.data?.projects;
  if (apps) {
    items.push({
      key: "pending",
      label: "Projects awaiting confirmation",
      value: formatNumber(apps.pendingConfirmation),
      detail: "New names CI sent in: confirm them, or merge them into an existing project.",
      tone: apps.pendingConfirmation > 0 ? "act" : "ok",
      to: "/admin/pending",
    });
    items.push({
      key: "stale",
      label: "Stale projects",
      value: formatNumber(apps.stale),
      detail: `Active, but no build received in ${stats.data!.staleThresholdDays} days: still deployed, or retired?`,
      tone: apps.stale > 0 ? "warn" : "ok",
      to: "/projects?staleOnly=true",
    });
    items.push({
      key: "never",
      label: "Never scanned",
      value: formatNumber(apps.neverScanned),
      detail: "Registered, but CI has not sent a first SBOM yet.",
      tone: apps.neverScanned > 0 ? "warn" : "ok",
      to: "/admin/projects",
    });
  }
  if (access.data) {
    const n = access.data.pendingCount;
    items.push({
      key: "access",
      label: "People waiting for access",
      value: formatNumber(n),
      detail: "Signed in through the directory but have no account yet.",
      tone: n > 0 ? "act" : "ok",
      to: "/admin/access/users",
    });
  }
  if (adWaiting.data && adWaiting.data.length > 0) {
    const n = adWaiting.data.length;
    items.push({
      key: "ad",
      label: "AD groups waiting for approval",
      value: formatNumber(n),
      detail: "Match the squad rule and have no squad yet: approve or dismiss them.",
      tone: "act",
      to: "/admin/directory?part=waiting",
    });
  }
  if (risks.data) {
    const n = risks.data.filter((r) => r.expired).length;
    if (n > 0) {
      items.push({
        key: "risks",
        label: "Accepted risks past their review date",
        value: formatNumber(n),
        detail: "No longer applied: review each one, renew it or let it go.",
        tone: "warn",
        to: "/admin/accepted-risks",
      });
    }
  }
  if (gitlab.data && gitlab.data.problems.length > 0) {
    const n = gitlab.data.problems.length;
    items.push({
      key: "gitlab",
      label: "Repository problems",
      value: formatNumber(n),
      detail: "Linked GitLab repositories that are archived, being deleted or gone.",
      tone: "warn",
      to: "/admin/repositories?part=check",
    });
  }
  for (const m of inRepositories.data?.malicious ?? []) {
    items.push({
      key: `malicious:${m.buildOnly}:${m.serverId}:${m.repoId}:${m.name}:${m.version}`,
      label: `Malicious ${m.buildOnly ? "build " : ""}package in ${m.path}: ${m.name} ${m.version ?? ""}`.trim(),
      value: "now",
      detail: `In a lock file of a repository no project checks, found ${formatRelative(m.foundAt)}. The line goes when someone presses “Seen”, or when the package is gone.`,
      tone: "act",
      to: `/admin/repository-list/${m.serverId}/${m.repoId}`,
    });
  }
  if (inRepositories.data && inRepositories.data.unreadable > 0) {
    const n = inRepositories.data.unreadable;
    items.push({
      key: "lock-files",
      label: "Repositories with a lock file that could not be read",
      value: formatNumber(n),
      detail: "Their packages are not known, or not all of them.",
      tone: "warn",
      to: "/admin/repository-list?packages=not_read",
    });
  }
  for (const t of tokens.data ?? []) {
    const days = t.at ? Math.max(0, Math.ceil((new Date(t.at).getTime() - Date.now()) / 86_400_000)) : 0;
    items.push({
      key: `token:${t.serverId}`,
      label:
        t.kind === "refused"
          ? `GitLab refused the token of “${t.serverName}”`
          : `The token of “${t.serverName}” ${t.kind === "expired" ? "expired" : "expires"} on ${formatDayMonthYear(t.at)}`,
      value: t.kind === "expires" ? `${days} ${days === 1 ? "day" : "days"}` : "now",
      detail: t.kind === "expires" ? "Enter a new token before that day: nothing is read from GitLab after it." : `Nothing is read from GitLab until a new token is entered.`,
      tone: t.kind === "expires" ? "warn" : "act",
      to: `/admin/repositories?part=server:${t.serverId}`,
    });
  }
  if (errors.data) {
    const n = errors.data.serverErrors;
    items.push({
      key: "errors",
      label: "Server errors",
      value: formatNumber(n),
      detail: `Requests that failed on the server, last ${errors.data.retentionDays} days.`,
      tone: n > 0 ? "warn" : "ok",
      to: "/admin/errors",
    });
  }
  if (vuln.data) {
    const db = vuln.data.database;
    const age = db?.ageHours ?? null;
    items.push({
      key: "vulndb",
      label: "Vulnerability database",
      value: !vuln.data.enabled ? "off" : !db?.present || !db.valid ? "missing" : age !== null ? `${Math.round(age)} h old` : "ready",
      detail: !vuln.data.enabled
        ? "Vulnerability scanning is switched off."
        : db?.builtAt
          ? `Built ${formatRelative(db.builtAt)}. Older than two days means updates are failing.`
          : "No usable database: findings cannot be matched.",
      tone: !vuln.data.enabled ? "ok" : !db?.present || !db.valid ? "act" : age !== null && age > 48 ? "warn" : "ok",
      to: "/admin/scanners/vulnerabilities",
    });
  }
  if (malicious.data) {
    const built = malicious.data.feedBuiltAt;
    const ageH = built ? (Date.now() - new Date(built).getTime()) / 3_600_000 : null;
    items.push({
      key: "malicious",
      label: "Malicious package feed",
      value: !malicious.data.enabled ? "off" : built ? formatRelative(built) : "missing",
      detail: !malicious.data.enabled
        ? "Malicious package checks are switched off."
        : `Refreshed every ${malicious.data.intervalHours} h.`,
      tone: !malicious.data.enabled ? "ok" : ageH === null ? "act" : ageH > malicious.data.intervalHours * 3 ? "warn" : "ok",
      to: "/admin/scanners/malicious",
    });
  }

  const rank: Record<Tone, number> = { act: 0, warn: 1, ok: 2 };
  items.sort((a, b) => rank[a.tone] - rank[b.tone]);
  const open = items.filter((i) => i.tone !== "ok").length;

  return (
    <Card>
      <CardHeader
        title={open > 0 ? "Needs You" : "Nothing Needs You"}
        subtitle="What is waiting on an administrator, most urgent first. Each line opens the page that handles it."
      />
      <ul className="divide-y divide-border-base">
        {items.map((item) => (
          <li key={item.key}>
            <Link to={item.to} className="flex items-center gap-3 px-4 py-3 hover:bg-bg-subtle">
              <span aria-hidden="true" className={`size-2 shrink-0 rounded-full ${DOT[item.tone]}`} />
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium text-text-base">{item.label}</span>
                <span className="block text-xs text-text-muted">{item.detail}</span>
              </span>
              <span className={`nums shrink-0 text-sm font-semibold ${item.tone === "ok" ? "text-text-muted" : "text-text-base"}`}>
                {item.value}
              </span>
              <span aria-hidden="true" className="text-text-faint">
                ›
              </span>
            </Link>
          </li>
        ))}
        {items.length === 0 ? <li className="px-4 py-6 text-sm text-text-muted">Loading…</li> : null}
      </ul>
    </Card>
  );
}
