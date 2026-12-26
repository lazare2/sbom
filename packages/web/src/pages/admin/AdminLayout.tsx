import { useCallback, useMemo, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router";
import {
  useAccessRequests,
  useApiErrorSummary,
  useDashboardStats,
  useVulnSuppressions,
} from "../../lib/queries.ts";
import { useCandidates } from "../../lib/directory.ts";
import { useRepositoryCheck } from "../../lib/repositories.ts";
import { PageTitleInMenu } from "../../components/ui.tsx";

type Tone = "info" | "warn" | "danger";
type CountKey = "neverScanned" | "pending" | "accessRequests" | "adWaiting" | "risksPastReview" | "gitlabProblems" | "errors";

interface AdminLink {
  to: string;
  label: string;
  count?: CountKey;
}
interface AdminGroup {
  title: string;
  links: AdminLink[];
}

/** Each count's color: red is broken, amber is waiting on a decision, blue is for information. */
const TONE_OF: Record<CountKey, Tone> = {
  neverScanned: "warn",
  pending: "warn",
  accessRequests: "info",
  adWaiting: "info",
  risksPastReview: "warn",
  gitlabProblems: "warn",
  errors: "danger",
};
const TONE_RANK: Record<Tone, number> = { info: 1, warn: 2, danger: 3 };
const TONE_CLASS: Record<Tone, string> = {
  info: "bg-accent-subtle text-accent",
  warn: "bg-warn-subtle text-warn",
  danger: "bg-danger-subtle text-danger",
};

/**
 * The admin menu, by subject. Every page keeps the address it had (old ones redirect), so
 * bookmarks and links in emails still land.
 */
const GROUPS: AdminGroup[] = [
  {
    title: "Projects",
    links: [
      { to: "/admin/projects", label: "Projects", count: "neverScanned" },
      { to: "/admin/pending", label: "Awaiting Confirmation", count: "pending" },
      { to: "/admin/attributes", label: "Attributes" },
      { to: "/admin/environments", label: "Environments" },
    ],
  },
  {
    title: "People",
    links: [
      { to: "/admin/access/users", label: "Users", count: "accessRequests" },
      { to: "/admin/access/squads", label: "Squads" },
      { to: "/admin/access/tribes", label: "Tribes" },
      { to: "/admin/access/groups", label: "Groups" },
      { to: "/admin/access/roles", label: "Roles" },
    ],
  },
  {
    title: "Sign-in & Directory",
    links: [
      { to: "/admin/authentication", label: "Sign-in Methods" },
      { to: "/admin/directory", label: "Active Directory", count: "adWaiting" },
    ],
  },
  {
    title: "Security",
    links: [
      { to: "/admin/scanners/vulnerabilities", label: "Vulnerability Scanning" },
      { to: "/admin/scanners/malicious", label: "Malicious Packages" },
      { to: "/admin/scanners/secrets", label: "Secret Scanning" },
      { to: "/admin/accepted-risks", label: "Accepted Risks", count: "risksPastReview" },
      { to: "/admin/fix-rules", label: "Fix Rules" },
    ],
  },
  {
    title: "Reports & Email",
    links: [
      { to: "/admin/automatic-emails", label: "Automatic Emails" },
      { to: "/admin/reports", label: "Reports" },
      { to: "/admin/email", label: "Mail Server" },
    ],
  },
  {
    title: "Integrations",
    links: [
      { to: "/admin/repositories", label: "GitLab", count: "gitlabProblems" },
      { to: "/admin/repository-list", label: "Repositories" },
    ],
  },
  {
    title: "System",
    links: [
      { to: "/admin/modules", label: "Modules" },
      { to: "/admin/database", label: "Database" },
      { to: "/admin/maintenance", label: "Maintenance" },
      { to: "/admin/audit", label: "Audit Log" },
      { to: "/admin/errors", label: "Error Log", count: "errors" },
    ],
  },
];

/** "Find a setting": what people look for, and the page that has it. */
const SETTINGS: Array<[label: string, to: string]> = [
  ["Mail server (SMTP) and test email", "/admin/email"],
  ["Target dates: days to fix a vulnerability", "/admin/fix-rules"],
  ["Needs attention rules", "/admin/fix-rules"],
  ["Build overdue: average or fixed days", "/admin/fix-rules"],
  ["Severities shown in tables", "/admin/fix-rules"],
  ["Days without a scan (stale projects)", "/admin/projects"],
  ["Register a project", "/admin/projects"],
  ["Confirm or merge new projects", "/admin/pending"],
  ["Project attributes (owner, importance…)", "/admin/attributes"],
  ["Environments and stage order", "/admin/environments"],
  ["Vulnerability database update interval", "/admin/scanners/vulnerabilities"],
  ["Scanners: Grype, Trivy, OSV.dev", "/admin/scanners/vulnerabilities"],
  ["JFrog Xray connection", "/admin/scanners/vulnerabilities"],
  ["Switch vulnerability scanning on or off", "/admin/scanners/vulnerabilities"],
  ["Accepted risks and review dates", "/admin/accepted-risks"],
  ["Malicious feed refresh", "/admin/scanners/malicious"],
  ["Malicious package email alerts", "/admin/automatic-emails"],
  ["KEV (exploited vulnerability) email alerts", "/admin/automatic-emails"],
  ["Daily summary emails", "/admin/automatic-emails"],
  ["Email templates and placeholders", "/admin/automatic-emails?tab=templates"],
  ["Emails sent, skipped and failed", "/admin/automatic-emails?tab=history"],
  ["Notification email of a user", "/admin/access/users"],
  ["Time zone of emails and reports", "/admin/email"],
  ["Switch secret scanning (gitleaks) on or off", "/admin/scanners/secrets"],
  ["Who sees secret findings", "/admin/scanners/secrets"],
  ["Which repositories secret scanning reads, and when", "/admin/scanners/secrets"],
  ["Secret scanning rules: false positives, skipped paths, test folders, placeholder words", "/admin/scanners/secrets"],
  ["Scan every repository for secrets now", "/admin/scanners/secrets"],
  ["Single sign-on (OpenID Connect)", "/admin/authentication"],
  ["Single sign-on redirect URI", "/admin/authentication"],
  ["Local passwords", "/admin/authentication"],
  ["AD password sign-in", "/admin/directory?part=password"],
  ["AD connection (LDAPS, StartTLS)", "/admin/directory?part=connection"],
  ["Squad rule (AD group pattern)", "/admin/directory?part=rule"],
  ["AD groups waiting for approval", "/admin/directory?part=waiting"],
  ["Directory sync schedule and safety limits", "/admin/directory?part=sync"],
  ["Role names", "/admin/access/roles"],
  ["Access requests", "/admin/access/users"],
  ["Sign-in history", "/admin/access/users?tab=sign-ins"],
  ["Reset a password", "/admin/access/users"],
  ["What a person sees (access)", "/admin/access/users"],
  ["GitLab servers and token", "/admin/repositories?part=add"],
  ["Repository link suggestions", "/admin/repositories?part=suggestions"],
  ["Repository check schedule", "/admin/repositories?part=check"],
  ["Which repositories are looked at, and when", "/admin/repositories?part=repositories"],
  ["Repositories nobody checks", "/admin/repository-list"],
  ["Packages of repositories without a project", "/admin/repositories?part=repositories"],
  ["Dockerfiles and PHP versions out of support", "/admin/repository-list?ended=true"],
  ["Monthly report recipients, send time and message", "/admin/automatic-emails"],
  ["Generate a report", "/admin/reports"],
  ["Switch modules on or off", "/admin/modules"],
  ["Database on another server (PostgreSQL)", "/admin/database"],
  ["Package provenance repair", "/admin/maintenance"],
  ["Audit log", "/admin/audit"],
  ["Error log", "/admin/errors"],
  ["Pipeline tokens (CI uploads)", "/api-access#pipeline-tokens"],
];

const CLOSED_KEY = "sbom.admin.closedGroups";

/**
 * The folded groups. The first time, every group is folded except the one holding the page
 * being opened; from then on, whatever was last folded or opened.
 */
function readClosed(openTitle: string | undefined): string[] {
  try {
    const stored = window.localStorage.getItem(CLOSED_KEY);
    if (stored !== null) {
      const value = JSON.parse(stored);
      return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
    }
    const first = GROUPS.map((g) => g.title).filter((t) => t !== openTitle);
    window.localStorage.setItem(CLOSED_KEY, JSON.stringify(first));
    return first;
  } catch {
    return GROUPS.map((g) => g.title).filter((t) => t !== openTitle);
  }
}

function Count({ n, tone, title }: { n: number; tone: Tone; title?: string }) {
  return (
    <span title={title} className={`nums min-w-5 shrink-0 rounded-full px-1.5 py-px text-center text-[11px] font-bold ${TONE_CLASS[tone]}`}>
      {n}
    </span>
  );
}

/** The counts behind the menu's badges. Zero, or not known yet, shows nothing. */
function useAdminCounts(): Record<CountKey, number> {
  const stats = useDashboardStats();
  const access = useAccessRequests("pending");
  const errors = useApiErrorSummary();
  const ad = useCandidates(false);
  const gitlab = useRepositoryCheck();
  const risks = useVulnSuppressions();
  return {
    neverScanned: stats.data?.projects.neverScanned ?? 0,
    pending: stats.data?.projects.pendingConfirmation ?? 0,
    accessRequests: access.data?.pendingCount ?? 0,
    adWaiting: ad.data?.length ?? 0,
    risksPastReview: risks.data?.filter((r) => r.expired).length ?? 0,
    gitlabProblems: gitlab.data?.problems.length ?? 0,
    errors: errors.data?.serverErrors ?? 0,
  };
}

const COUNT_TITLE: Record<CountKey, string> = {
  neverScanned: "registered, never scanned",
  pending: "waiting for confirmation",
  accessRequests: "waiting for an account",
  adWaiting: "AD groups waiting for approval",
  risksPastReview: "past their review date",
  gitlabProblems: "repository problems",
  errors: "server errors",
};

/**
 * Administration: the admin menu on the left (groups that fold, with what waits on an
 * administrator counted on each page and, folded, on its group), the page on the right. The
 * highlighted entry says where you are, so pages show no title of their own; one is kept for
 * screen readers.
 */
export function AdminLayout() {
  const counts = useAdminCounts();
  const { pathname } = useLocation();
  const [closed, setClosed] = useState(() =>
    readClosed(GROUPS.find((g) => g.links.some((l) => pathname === l.to || pathname.startsWith(`${l.to}/`)))?.title),
  );
  const [query, setQuery] = useState("");

  const matches = useCallback(
    (to: string) => pathname === to || pathname.startsWith(`${to}/`),
    [pathname],
  );
  const current = GROUPS.flatMap((g) => g.links).find((l) => matches(l.to));
  const onHome = pathname === "/admin" || pathname === "/admin/";

  const toggle = (title: string) => {
    const next = closed.includes(title) ? closed.filter((t) => t !== title) : [...closed, title];
    setClosed(next);
    try {
      window.localStorage.setItem(CLOSED_KEY, JSON.stringify(next));
    } catch {
      // Not remembered, still folded.
    }
  };

  let total = 0;
  let worst: Tone = "info";
  for (const key of Object.keys(counts) as CountKey[]) {
    if (counts[key] === 0) continue;
    total += counts[key];
    if (TONE_RANK[TONE_OF[key]] > TONE_RANK[worst]) worst = TONE_OF[key];
  }

  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const hits = useMemo(() => {
    if (query.trim().length < 2) return [];
    const where = (to: string) => {
      const path = to.split(/[?#]/)[0]!;
      const group = GROUPS.find((g) => g.links.some((l) => l.to === path));
      const link = group?.links.find((l) => l.to === path);
      return group && link ? `${group.title} › ${link.label}` : "Your Work › API Tokens, outside Admin";
    };
    return SETTINGS.map(([label, to]) => ({ label, to, where: where(to) }))
      .filter((s) => words.every((w) => `${s.label} ${s.where}`.toLowerCase().includes(w)))
      .slice(0, 8);
  }, [query, words]);

  return (
    <div className="flex flex-col gap-5 md:flex-row">
      <nav
        aria-label="Administration"
        className="flex w-full shrink-0 flex-col gap-0.5 self-start md:sticky md:top-[81px] md:max-h-[calc(100vh-105px)] md:w-52 md:overflow-y-auto md:pr-1"
      >
        <div className="px-2 pb-2 text-[15px] font-bold text-text-base">Administration</div>
        <div className="relative px-0.5 pb-2">
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setQuery("");
            }}
            aria-label="Find a setting"
            placeholder="Find a setting…"
            className="h-8 w-full rounded-md border border-border-strong bg-bg-subtle px-2.5 text-[13px] text-text-base placeholder:text-text-faint"
          />
          {query.trim().length >= 2 ? (
            <div className="mt-1 overflow-hidden rounded-lg border border-border-base bg-bg-raised shadow-md">
              {hits.map((h) => (
                <Link
                  key={h.label}
                  to={h.to}
                  onClick={() => setQuery("")}
                  className="block border-b border-border-base px-2.5 py-2 last:border-b-0 hover:bg-bg-subtle"
                >
                  <span className="block text-[13px] font-medium text-text-base">{h.label}</span>
                  <span className="mt-0.5 block text-[11px] text-text-muted">{h.where}</span>
                </Link>
              ))}
              {hits.length === 0 ? <p className="px-2.5 py-2 text-xs text-text-muted">No setting matches.</p> : null}
            </div>
          ) : null}
        </div>

        <NavLink
          to="/admin"
          end
          className={`mb-1 flex h-9 items-center gap-2 rounded-md px-2.5 text-[13px] font-semibold ${
            onHome ? "bg-accent-subtle text-accent" : "text-text-base hover:bg-bg-subtle"
          }`}
        >
          <span className="flex-1">Needs You</span>
          {total > 0 ? <Count n={total} tone={worst} title={`${total} waiting on an administrator`} /> : null}
        </NavLink>

        {GROUPS.map((group) => {
          const holdsCurrent = group.links.some((l) => matches(l.to));
          // The group with the page on screen always stays open.
          const open = holdsCurrent || !closed.includes(group.title);
          let sum = 0;
          let tone: Tone = "info";
          for (const link of group.links) {
            const n = link.count ? counts[link.count] : 0;
            if (n === 0 || !link.count) continue;
            sum += n;
            if (TONE_RANK[TONE_OF[link.count]] > TONE_RANK[tone]) tone = TONE_OF[link.count];
          }
          return (
            <div key={group.title} className="border-t border-border-base pt-0.5">
              <button
                type="button"
                onClick={() => toggle(group.title)}
                disabled={holdsCurrent}
                aria-expanded={open}
                className="flex h-8 w-full items-center gap-1.5 rounded-md px-2 text-left text-[11px] font-semibold uppercase tracking-wide text-text-muted hover:bg-bg-subtle disabled:cursor-default disabled:hover:bg-transparent"
              >
                <svg
                  aria-hidden="true"
                  viewBox="0 0 24 24"
                  className={`size-3 shrink-0 transition-transform ${open ? "rotate-90" : ""}`}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <path d="M9 6l6 6-6 6" />
                </svg>
                <span className="flex-1">{group.title}</span>
                {!open && sum > 0 ? <Count n={sum} tone={tone} /> : null}
              </button>
              {open ? (
                <div className="flex flex-col gap-px pb-1.5">
                  {group.links.map((link) => {
                    const n = link.count ? counts[link.count] : 0;
                    const active = matches(link.to);
                    return (
                      <Link
                        key={link.to}
                        to={link.to}
                        aria-current={active ? "page" : undefined}
                        className={`flex h-8 items-center gap-2 rounded-md pl-6 pr-2 text-[13px] ${
                          active ? "bg-accent-subtle font-semibold text-accent" : "font-medium text-text-base hover:bg-bg-subtle"
                        }`}
                      >
                        <span className="min-w-0 flex-1 truncate">{link.label}</span>
                        {n > 0 && link.count ? <Count n={n} tone={TONE_OF[link.count]} title={`${n} ${COUNT_TITLE[link.count]}`} /> : null}
                      </Link>
                    );
                  })}
                </div>
              ) : null}
            </div>
          );
        })}
      </nav>

      <div className="min-w-0 flex-1">
        <h1 className="sr-only">{onHome ? "Needs You" : (current?.label ?? "Administration")}</h1>
        <PageTitleInMenu.Provider value={true}>
          <Outlet />
        </PageTitleInMenu.Provider>
      </div>
    </div>
  );
}
