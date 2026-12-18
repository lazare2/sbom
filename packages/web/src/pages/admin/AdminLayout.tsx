import { Link, NavLink, Outlet, useLocation } from "react-router";
import { useAccessRequests, useDashboardStats } from "../../lib/queries.ts";
import { PageHeader } from "../../components/ui.tsx";
import { WEB_MODULES } from "../../modules/index.tsx";

type Badge = "pending" | "accessRequests";
interface AdminLink {
  to: string;
  label: string;
  end?: boolean;
  badge?: Badge;
}
interface AdminSection {
  title: string;
  links: AdminLink[];
}

/** Module settings pages without a section of their own, placed by what they are about. */
const MODULE_PAGES = WEB_MODULES.flatMap((m) => m.adminPages ?? []);
const moduleLinks = (where: (path: string) => boolean): AdminLink[] =>
  MODULE_PAGES.filter((p) => p.section === undefined && where(p.path)).map((p) => ({ to: `/admin/${p.path}`, label: p.label }));
const PEOPLE_MODULES = new Set(["directory"]);
const INTEGRATION_MODULES = new Set(["repositories", "reports"]);

/**
 * The admin menu: daily work first (the home page's queue, then projects and people), the
 * set-once settings after. Every page keeps the address it had, so old links still land.
 */
const SECTIONS: AdminSection[] = [
  { title: "Home", links: [{ to: "/admin", label: "Admin home", end: true }] },
  {
    title: "Projects",
    links: [
      { to: "/admin/projects", label: "Projects" },
      { to: "/admin/pending", label: "Awaiting confirmation", badge: "pending" },
      { to: "/admin/attributes", label: "Attributes" },
      { to: "/admin/environments", label: "Environments" },
    ],
  },
  {
    title: "People & access",
    links: [
      { to: "/admin/access/users", label: "Users", badge: "accessRequests" },
      { to: "/admin/access/squads", label: "Squads" },
      { to: "/admin/access/tribes", label: "Tribes" },
      { to: "/admin/access/groups", label: "Groups" },
      ...moduleLinks((p) => PEOPLE_MODULES.has(p)),
      { to: "/admin/access/roles", label: "Roles" },
      { to: "/admin/authentication", label: "Sign-in" },
    ],
  },
  {
    title: "Scanning",
    links: [
      ...MODULE_PAGES.filter((p) => p.section === "scanners").map((p) => ({ to: `/admin/scanners/${p.path}`, label: p.label })),
      { to: "/admin/modules", label: "Modules" },
    ],
  },
  {
    title: "Integrations",
    links: [...moduleLinks((p) => INTEGRATION_MODULES.has(p))],
  },
  {
    title: "System",
    links: [
      { to: "/admin/configuration", label: "Configuration" },
      ...moduleLinks((p) => !PEOPLE_MODULES.has(p) && !INTEGRATION_MODULES.has(p)),
      { to: "/admin/audit", label: "Audit log" },
      { to: "/admin/errors", label: "Error log" },
    ],
  },
];

export function AdminLayout() {
  const stats = useDashboardStats();
  const pending = stats.data?.projects.pendingConfirmation ?? 0;
  // People the directory signed in who have no account yet: a colleague locked out, waiting on
  // an administrator noticing, so the count shows from every admin page.
  const accessRequests = useAccessRequests("pending");
  const waiting = accessRequests.data?.pendingCount ?? 0;

  const badgeFor = (badge: Badge | undefined) => {
    if (badge === "pending" && pending > 0) {
      return (
        <span className="nums rounded-full bg-warn-subtle px-1.5 py-0.5 text-[10px] font-semibold text-warn">
          {pending}
        </span>
      );
    }
    if (badge === "accessRequests" && waiting > 0) {
      return (
        <span
          className="nums rounded-full bg-accent-subtle px-1.5 py-0.5 text-[10px] font-semibold text-accent"
          title={`${waiting} ${waiting === 1 ? "person is" : "people are"} waiting for an account`}
        >
          {waiting}
        </span>
      );
    }
    return null;
  };

  // The section holding the page on screen: the longest link that the address starts with.
  const { pathname } = useLocation();
  const matches = (to: string, end?: boolean) => (end ? pathname === to || pathname === `${to}/` : pathname === to || pathname.startsWith(`${to}/`));
  const current =
    SECTIONS.find((s) => s.links.some((l) => l.to !== "/admin" && matches(l.to, l.end))) ?? SECTIONS[0]!;
  const sectionBadge = (section: AdminSection) => section.links.map((l) => badgeFor(l.badge)).find((b) => b !== null) ?? null;

  return (
    <>
      <PageHeader title="Administration" />
      {/* Sections along the top; under them, the pages of the section you are in. */}
      <nav aria-label="Admin sections" className="mb-2 flex flex-wrap gap-1 border-b border-border-base">
        {/* A section with no pages (Integrations with its modules off) is not shown. */}
        {SECTIONS.filter((section) => section.links.length > 0).map((section) => {
          const active = section === current;
          return (
            <Link
              key={section.title}
              to={section.links[0]!.to}
              aria-current={active ? "page" : undefined}
              className={`-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm transition-colors ${
                active
                  ? "border-accent font-medium text-accent"
                  : "border-transparent text-text-muted hover:text-text-base"
              }`}
            >
              {section.title}
              {sectionBadge(section)}
            </Link>
          );
        })}
      </nav>
      {current.links.length > 1 ? (
        <nav aria-label={`${current.title} pages`} className="mb-5 flex flex-wrap gap-1 rounded-md bg-bg-subtle p-1">
          {current.links.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              end={link.end ?? false}
              className={({ isActive }) =>
                `inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                  isActive ? "bg-bg-raised text-text-base shadow-sm" : "text-text-muted hover:text-text-base"
                }`
              }
            >
              {link.label}
              {badgeFor(link.badge)}
            </NavLink>
          ))}
        </nav>
      ) : (
        <div className="mb-5" />
      )}
      <Outlet />
    </>
  );
}
