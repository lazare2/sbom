import { NavLink, Outlet } from "react-router";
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
const INTEGRATION_MODULES = new Set(["reports"]);

/**
 * The admin menu: daily work first (the home page's queue, then applications and people), the
 * set-once settings after. Every page keeps the address it had, so old links still land.
 */
const SECTIONS: AdminSection[] = [
  { title: "", links: [{ to: "/admin", label: "Admin home", end: true }] },
  {
    title: "Applications",
    links: [
      { to: "/admin/applications", label: "Applications" },
      { to: "/admin/pending", label: "Awaiting confirmation", badge: "pending" },
      { to: "/admin/attributes", label: "Attributes" },
      { to: "/admin/environments", label: "Environments" },
    ],
  },
  {
    title: "People & access",
    links: [
      { to: "/admin/access/users", label: "Users", badge: "accessRequests" },
      { to: "/admin/access/tribes", label: "Tribes" },
      { to: "/admin/access/squads", label: "Squads" },
      { to: "/admin/access/groups", label: "Groups" },
      ...moduleLinks((p) => PEOPLE_MODULES.has(p)),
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
    links: [{ to: "/admin/tokens", label: "CI tokens" }, ...moduleLinks((p) => INTEGRATION_MODULES.has(p))],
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
  const pending = stats.data?.applications.pendingConfirmation ?? 0;
  // People the directory signed in who have no account yet: a colleague locked out, waiting on
  // an administrator noticing, so the count shows from every admin page.
  const accessRequests = useAccessRequests("pending");
  const waiting = accessRequests.data?.pendingCount ?? 0;

  const badgeFor = (badge: Badge | undefined) => {
    if (badge === "pending" && pending > 0) {
      return (
        <span className="nums ml-auto rounded-full bg-warn-subtle px-1.5 py-0.5 text-[10px] font-semibold text-warn">
          {pending}
        </span>
      );
    }
    if (badge === "accessRequests" && waiting > 0) {
      return (
        <span
          className="nums ml-auto rounded-full bg-accent-subtle px-1.5 py-0.5 text-[10px] font-semibold text-accent"
          title={`${waiting} ${waiting === 1 ? "person is" : "people are"} waiting for an account`}
        >
          {waiting}
        </span>
      );
    }
    return null;
  };

  return (
    <>
      <PageHeader title="Administration" />
      <div className="flex flex-col gap-5 md:flex-row md:items-start">
        <nav
          aria-label="Admin sections"
          className="grid shrink-0 grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-3 md:sticky md:top-[73px] md:w-52 md:grid-cols-1 md:gap-y-4"
        >
          {SECTIONS.map((section) => (
            <div key={section.title || "home"}>
              {section.title ? (
                <div className="mb-1 px-2.5 text-[11px] font-semibold tracking-wide text-text-faint uppercase">
                  {section.title}
                </div>
              ) : null}
              <div className="flex flex-col gap-0.5">
                {section.links.map((link) => (
                  <NavLink
                    key={link.to}
                    to={link.to}
                    end={link.end ?? false}
                    className={({ isActive }) =>
                      `flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm transition-colors ${
                        isActive
                          ? "bg-accent-subtle font-medium text-accent"
                          : "text-text-muted hover:bg-bg-subtle hover:text-text-base"
                      }`
                    }
                  >
                    {link.label}
                    {badgeFor(link.badge)}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>
        <div className="min-w-0 flex-1">
          <Outlet />
        </div>
      </div>
    </>
  );
}
