import { useCallback, useEffect, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";
import { ALL_ENVIRONMENTS_PATH, EnvironmentSwitcher } from "../environments/EnvironmentSwitcher.tsx";
import { WEB_MODULES } from "../modules/index.tsx";
import { useEnabledModuleIds } from "../modules/ModuleGate.tsx";
import { Badge, Button } from "./ui.tsx";
import { CollapseIcon, Logo, NavIcon } from "./icons.tsx";
import type { NavSection } from "../modules/types.ts";

type NavItem = { to: string; label: string; end: boolean; section: NavSection };

/** The core pages. Modules add their own entries (modules/index.tsx). */
const CORE_NAV: NavItem[] = [
  { to: "/", label: "Overview", end: true, section: "estate" },
  { to: "/projects", label: "Projects", end: false, section: "estate" },
  { to: "/search", label: "Package Search", end: false, section: "estate" },
];

const SECTION_TITLES: Record<NavSection, string> = {
  you: "Your Work",
  estate: "Estate",
  reports: "Reports",
};

/**
 * Each module's menu entries, shown only while the module is on and to the people they are for
 * (My teams to team leads and administrators).
 *
 * A permanently visible entry leading to a page that explains it has nothing to show is clutter
 * on every installation that does not use the module. The pages themselves stay routable
 * either way, so a pasted link still works and explains itself.
 */
function moduleNav(enabled: Set<string>, user: { role: string; isTeamLead?: boolean | undefined } | null): NavItem[] {
  return WEB_MODULES.filter((m) => enabled.has(m.id)).flatMap((m) =>
    (m.nav ?? [])
      .filter((item) => !item.visibleTo || (user !== null && item.visibleTo(user)))
      .map((item) => ({ to: item.to, label: item.label, end: item.end ?? false, section: item.section })),
  );
}

/** Where the menu's collapsed state is remembered: per person, per browser. */
const COLLAPSED_KEY = "sbom.menu.collapsed";

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_KEY) === "1";
  } catch {
    // Private windows and blocked storage: open expanded, as the default.
    return false;
  }
}

/** The menu's open/closed state, remembered, and toggled by Ctrl+\ as well as the button. */
function useCollapsedMenu() {
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const toggle = useCallback(() => {
    setCollapsed((was) => {
      const next = !was;
      try {
        window.localStorage.setItem(COLLAPSED_KEY, next ? "1" : "0");
      } catch {
        // Not remembered, still toggled.
      }
      return next;
    });
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "\\") {
        e.preventDefault();
        toggle();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [toggle]);
  return [collapsed, toggle] as const;
}

/**
 * One menu entry: icon and label, or the icon alone when the menu is collapsed - then the name
 * appears beside it on hover and keyboard focus, and is always its accessible name.
 */
function MenuLink({ to, end, label, collapsed }: { to: string; end: boolean; label: string; collapsed: boolean }) {
  return (
    <NavLink
      to={to}
      end={end}
      aria-label={collapsed ? label : undefined}
      className={({ isActive }) =>
        `group relative flex items-center rounded-md text-sm transition-colors ${
          collapsed ? "w-10 justify-center" : "gap-2.5 px-2.5"
        } h-8 ${
          isActive
            ? "bg-accent-subtle font-medium text-accent"
            : "text-text-muted hover:bg-bg-subtle hover:text-text-base"
        }`
      }
    >
      <NavIcon to={to} />
      {collapsed ? (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute left-full z-30 ml-2 hidden rounded-md bg-text-base px-2 py-1 text-xs font-medium whitespace-nowrap text-bg-raised shadow-md group-hover:block group-focus-visible:block"
        >
          {label}
        </span>
      ) : (
        label
      )}
    </NavLink>
  );
}

/**
 * A section's title row. Collapsed, the row keeps its height and shows a short rule instead of
 * the words, so every menu entry sits at the same height in both states.
 */
function SectionTitle({ collapsed, first, children }: { collapsed: boolean; first: boolean; children: string }) {
  return (
    <div className="mb-1 flex h-4 items-center px-2.5 text-[11px] font-semibold tracking-wide text-text-faint uppercase">
      {collapsed ? (first ? null : <span aria-hidden="true" className="h-px w-6 bg-border-base" />) : children}
    </div>
  );
}

export function Layout() {
  const [collapsed, toggleCollapsed] = useCollapsedMenu();
  const { user, logout, isAdmin } = useAuth();
  const navigate = useNavigate();
  // Cached for a minute by the query, so this does not add a request per navigation.
  const enabledModules = useEnabledModuleIds();
  const { environments } = useEnvironment();
  // The cross-environment page exists only once there is something to compare.
  const acrossNav: NavItem[] = environments.length >= 2
    ? [{ to: ALL_ENVIRONMENTS_PATH, label: "Environments Overview", end: true, section: "estate" }]
    : [];
  const items = [CORE_NAV[0]!, ...acrossNav, ...CORE_NAV.slice(1), ...moduleNav(enabledModules, user)];
  // Your work first, then the estate, then reports: the order a person's day goes in.
  const sections = (["you", "estate", "reports"] as const)
    .map((section) => ({ section, items: items.filter((i) => i.section === section) }))
    .filter((g) => g.items.length > 0);

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  const linkClass = ({ isActive }: { isActive: boolean }) =>
    `rounded-md px-2.5 py-1.5 text-sm transition-colors ${
      isActive
        ? "bg-accent-subtle font-medium text-accent"
        : "text-text-muted hover:bg-bg-subtle hover:text-text-base"
    }`;

  return (
    <div className="min-h-screen bg-bg">
      <header className="sticky top-0 z-20 border-b border-border-base bg-bg-raised/95 backdrop-blur">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 px-5 py-2.5">
          <NavLink to="/" className="flex items-center gap-2 text-sm font-semibold text-text-base">
            <Logo />
            SBOM Platform
          </NavLink>

          {/* Narrow screens: the same entries in one scrolling row, since there is no room for the side menu. */}
          <nav aria-label="Main (compact)" className="flex w-full items-center gap-1 overflow-x-auto md:hidden">
            {sections.flatMap((g) => g.items).map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end} className={linkClass}>
                {item.label}
              </NavLink>
            ))}
            {isAdmin ? (
              <NavLink to="/admin" className={linkClass}>
                Admin
              </NavLink>
            ) : null}
          </nav>

          <div className="ml-auto flex w-full flex-wrap items-center gap-x-3 gap-y-2 md:w-auto">
            {/* One box for a project, a package or a CVE. */}
            <form
              role="search"
              className="min-w-0 flex-1 md:flex-none"
              onSubmit={(e) => {
                e.preventDefault();
                const q = String(new FormData(e.currentTarget).get("q") ?? "").trim();
                if (q) navigate(`/find?q=${encodeURIComponent(q)}`);
              }}
            >
              <input
                name="q"
                type="search"
                placeholder="Project, package or CVE…"
                aria-label="Search projects, packages and vulnerabilities"
                className="h-[30px] w-full rounded-md border border-border-strong bg-bg-raised px-2 text-sm text-text-base md:w-56"
              />
            </form>
            {/*
              Beside the account rather than in the navigation, because it is not a place to
              go -- it changes what every other item in the navigation means.
            */}
            <EnvironmentSwitcher />
            {/*
              Beside the account too, and for the same reason: the API is not a page of the
              estate, it is a property of the account looking at it. Deliberately visible to
              every signed-in user rather than gated to administrators -- developers reading
              the inventory from a script is the case this exists for, and a credential they
              have to queue for is one four of them will end up sharing.
            */}
            {user ? (
              <NavLink
                to="/api-access"
                className={({ isActive }) =>
                  `rounded-md px-2.5 py-1.5 text-xs transition-colors ${
                    isActive
                      ? "bg-accent-subtle font-medium text-accent"
                      : "text-text-muted hover:bg-bg-subtle hover:text-text-base"
                  }`
                }
                title="The API address, and your personal tokens"
              >
                API
              </NavLink>
            ) : null}
            {user ? (
              <>
                <span className="hidden items-center gap-2 sm:flex">
                  <NavLink
                    to="/change-password"
                    className="text-xs text-text-muted hover:text-text-base hover:underline"
                    title="Change your password"
                  >
                    {user.email}
                  </NavLink>
                  {isAdmin ? <Badge tone="accent">Admin</Badge> : null}
                </span>
                <Button size="sm" variant="ghost" onClick={handleLogout}>
                  Sign out
                </Button>
              </>
            ) : null}
          </div>
        </div>
      </header>

      <div className="flex gap-6 px-5">
        {/*
          The side menu, by role: your own work first (My teams for team leads, My projects), then
          the estate, then reports, then Administration for administrators.
        */}
        <nav
          aria-label="Main"
          className={`sticky top-[57px] z-[15] hidden shrink-0 self-start py-6 md:flex md:flex-col ${collapsed ? "w-12 items-center" : "w-48"}`}
        >
          {sections.map((g, i) => (
            <div key={g.section} className={`mb-5 ${collapsed ? "flex flex-col items-center" : ""}`}>
              <SectionTitle collapsed={collapsed} first={i === 0}>
                {SECTION_TITLES[g.section]}
              </SectionTitle>
              <div className={`flex flex-col gap-0.5 ${collapsed ? "items-center" : ""}`}>
                {g.items.map((item) => (
                  // `end` on the overview link only: without it, "/" matches every route.
                  <MenuLink key={item.to} to={item.to} end={item.end} label={item.label} collapsed={collapsed} />
                ))}
              </div>
            </div>
          ))}
          {isAdmin ? (
            <div className={`mb-5 ${collapsed ? "flex flex-col items-center" : ""}`}>
              <SectionTitle collapsed={collapsed} first={false}>
                Administration
              </SectionTitle>
              <MenuLink to="/admin" end={false} label="Admin" collapsed={collapsed} />
            </div>
          ) : null}
          <button
            type="button"
            onClick={toggleCollapsed}
            aria-expanded={!collapsed}
            aria-label={collapsed ? "Expand menu" : "Collapse menu"}
            title={`${collapsed ? "Expand" : "Collapse"} menu (Ctrl+\\)`}
            className={`mt-2 flex items-center gap-2.5 rounded-md border-t border-border-base text-xs text-text-muted transition-colors hover:bg-bg-subtle hover:text-text-base ${
              collapsed ? "h-8 w-10 justify-center" : "h-8 px-2.5"
            }`}
          >
            <CollapseIcon collapsed={collapsed} />
            {collapsed ? null : "Collapse"}
          </button>
          <span className="mt-3 px-2.5 text-[10px] text-text-muted" title="Platform version">
            v{__APP_VERSION__}
          </span>
        </nav>

        <main className="min-w-0 flex-1 py-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
