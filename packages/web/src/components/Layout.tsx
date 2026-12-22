import { useCallback, useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { useAuth } from "../auth/AuthProvider.tsx";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";
import { ALL_ENVIRONMENTS_PATH, EnvironmentSwitcher } from "../environments/EnvironmentSwitcher.tsx";
import { WEB_MODULES } from "../modules/index.tsx";
import { useEnabledModuleIds } from "../modules/ModuleGate.tsx";
import { useSecretsAccess } from "../lib/queries.ts";
import { Badge, Button } from "./ui.tsx";
import { CollapseIcon, Logo, NavIcon } from "./icons.tsx";
import type { NavSection } from "../modules/types.ts";

type NavItem = { to: string; label: string; end: boolean; section: NavSection };

/** The core pages. Modules add their own entries (modules/index.tsx). */
const CORE_NAV: NavItem[] = [
  { to: "/", label: "Overview", end: true, section: "estate" },
  { to: "/projects", label: "Projects", end: false, section: "estate" },
  { to: "/search", label: "Package Search", end: false, section: "estate" },
  { to: "/api-access", label: "API Tokens", end: false, section: "you" },
  { to: "/profile", label: "My Profile", end: false, section: "you" },
];

const SECTION_TITLES: Record<NavSection, string> = {
  you: "Your Work",
  estate: "Estate",
  reports: "Reports",
};

/**
 * The Secrets area's menu. Secrets belong to repositories, which are the same in every
 * environment, so the environment picker is hidden there.
 */
const SECRETS_NAV: NavItem[] = [
  { to: "/secrets/my-teams", label: "My Teams", end: true, section: "you" },
  { to: "/secrets", label: "Overview", end: true, section: "estate" },
  { to: "/secrets/findings", label: "Findings", end: false, section: "estate" },
  { to: "/secrets/projects", label: "Projects", end: false, section: "estate" },
  { to: "/secrets/trends", label: "Trends", end: false, section: "reports" },
];

/** For administrators only: scanning one repository once. */
const ONE_OFF_NAV: NavItem = { to: "/secrets/one-off", label: "One-Off Scan", end: false, section: "estate" };

/** Which area this browser tab was last in, for the pages both areas share. */
const AREA_KEY = "sbom.area";

/**
 * Pages that belong to neither area: Administration, API Tokens, Change password. They keep the
 * area they were opened from (its switch, its folded menu), since their address cannot say it.
 */
function isShared(pathname: string): boolean {
  return ["/admin", "/api-access", "/profile", "/change-password"].some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

function readArea(): string | null {
  try {
    return window.sessionStorage.getItem(AREA_KEY);
  } catch {
    return null;
  }
}

/** Where the environment picker sits in SBOM: Secrets belong to repositories, in every environment. */
function AllEnvironments() {
  return (
    <div className="flex items-center gap-1.5" title="Secrets belong to repositories, which are the same in every environment.">
      <span className="text-xs uppercase tracking-wide text-text-faint">Environment</span>
      <span className="flex h-[30px] w-[220px] items-center rounded-md border border-border-base bg-bg-subtle px-2.5 text-sm text-text-muted">
        All environments
      </span>
    </div>
  );
}

/** SBOM | Secrets: which half of the platform the menu and pages are about. */
function AreaSwitch({ inSecrets }: { inSecrets: boolean }) {
  const item = (active: boolean) =>
    `px-2.5 py-1 text-xs font-medium transition-colors ${active ? "bg-accent text-white" : "text-text-muted hover:bg-bg-subtle hover:text-text-base"}`;
  return (
    <nav aria-label="Area" className="flex overflow-hidden rounded-md border border-border-strong">
      <NavLink to="/" className={item(!inSecrets)} aria-current={!inSecrets ? "page" : undefined}>
        SBOM
      </NavLink>
      <NavLink to="/secrets" className={`${item(inSecrets)} border-l border-border-strong`} aria-current={inSecrets ? "page" : undefined}>
        Secrets
      </NavLink>
    </nav>
  );
}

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

/**
 * Where the menu's collapsed state is remembered: per person, per browser. Admin has its own
 * setting, folded unless opened there, so its own menu beside it keeps the room for the page.
 */
const COLLAPSED_KEY = "sbom.menu.collapsed";
const ADMIN_COLLAPSED_KEY = "sbom.menu.collapsedInAdmin";

function readFlag(key: string, fallback: boolean): boolean {
  try {
    const value = window.localStorage.getItem(key);
    return value === null ? fallback : value === "1";
  } catch {
    // Private windows and blocked storage: the default.
    return fallback;
  }
}

function useRememberedFlag(key: string, fallback: boolean) {
  const [value, setValue] = useState(() => readFlag(key, fallback));
  const toggle = useCallback(() => {
    setValue((was) => {
      const next = !was;
      try {
        window.localStorage.setItem(key, next ? "1" : "0");
      } catch {
        // Not remembered, still toggled.
      }
      return next;
    });
  }, [key]);
  return [value, toggle] as const;
}

/**
 * The menu's open/closed state, remembered, and toggled by Ctrl+\ as well as the button. In
 * Admin it starts folded to icons, and opening it there does not open it elsewhere.
 */
function useCollapsedMenu(inAdmin: boolean) {
  const [collapsedHere, toggleHere] = useRememberedFlag(COLLAPSED_KEY, false);
  const [collapsedInAdmin, toggleInAdmin] = useRememberedFlag(ADMIN_COLLAPSED_KEY, true);
  const collapsed = inAdmin ? collapsedInAdmin : collapsedHere;
  const toggle = inAdmin ? toggleInAdmin : toggleHere;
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
        } h-9 ${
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
  const pathname = useLocation().pathname;
  const inAdmin = pathname.startsWith("/admin");
  const pathInSecrets = pathname === "/secrets" || pathname.startsWith("/secrets/");
  const shared = isShared(pathname);
  const secretsAccess = useSecretsAccess();
  const showAreaSwitch = secretsAccess.data?.canSee === true;
  const [lastArea, setLastArea] = useState(readArea);
  useEffect(() => {
    if (shared) return;
    const area = pathInSecrets ? "secrets" : "sbom";
    setLastArea(area);
    try {
      window.sessionStorage.setItem(AREA_KEY, area);
    } catch {
      // Not remembered: shared pages then show SBOM.
    }
  }, [shared, pathInSecrets]);
  const inSecrets = pathInSecrets || (shared && showAreaSwitch && lastArea === "secrets");
  const [collapsed, toggleCollapsed] = useCollapsedMenu(inAdmin);
  const { user, logout, isAdmin } = useAuth();
  const navigate = useNavigate();
  // Cached for a minute by the query, so this does not add a request per navigation.
  const enabledModules = useEnabledModuleIds();
  const { environments } = useEnvironment();
  // The cross-environment page exists only once there is something to compare.
  const acrossNav: NavItem[] = environments.length >= 2
    ? [{ to: ALL_ENVIRONMENTS_PATH, label: "Envs Overview", end: true, section: "estate" }]
    : [];
  const items = inSecrets ? (user?.role === "admin" ? [...SECRETS_NAV.slice(0, -1), ONE_OFF_NAV, ...SECRETS_NAV.slice(-1)] : SECRETS_NAV) : [CORE_NAV[0]!, ...acrossNav, ...CORE_NAV.slice(1), ...moduleNav(enabledModules, user)];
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
          {showAreaSwitch ? <AreaSwitch inSecrets={inSecrets} /> : null}

          {/* Narrow screens: the same entries in one scrolling row, since there is no room for the side menu. */}
          <nav aria-label="Main (compact)" className="flex w-full items-center gap-1 overflow-x-auto md:hidden">
            {isAdmin ? (
              <NavLink to="/admin" className={linkClass}>
                Admin
              </NavLink>
            ) : null}
            {sections.flatMap((g) => g.items).map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end} className={linkClass}>
                {item.label}
              </NavLink>
            ))}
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
            {/* Administration keeps the picker from either area: some of its pages use it. */}
            {inSecrets && !inAdmin ? <AllEnvironments /> : <EnvironmentSwitcher />}
            {user ? (
              <>
                <span className="hidden items-center gap-2 sm:flex">
                  <NavLink
                    to="/profile"
                    className="text-xs text-text-muted hover:text-text-base hover:underline"
                    title="My Profile"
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

      <div className="flex gap-3 px-5">
        {/*
          The side menu, by role: Administration first for administrators, then your own work
          (My Teams for team leads), the estate, then reports.
        */}
        <nav
          aria-label="Main"
          className={`sticky top-[57px] z-[15] hidden min-h-[calc(100vh-57px)] shrink-0 self-start border-r py-6 md:flex md:flex-col ${inAdmin ? "border-border-strong" : "border-border-base"} ${collapsed ? "w-14 items-center pr-1" : "w-40 pr-1.5"}`}
        >
          {/* Administrators only, so it costs nobody else a line: first, where they look for it. */}
          {isAdmin ? (
            <div className={`mb-5 ${collapsed ? "flex flex-col items-center" : ""}`}>
              <SectionTitle collapsed={collapsed} first>
                Administration
              </SectionTitle>
              <MenuLink to="/admin" end={false} label="Admin" collapsed={collapsed} />
            </div>
          ) : null}
          {sections.map((g, i) => (
            <div key={g.section} className={`mb-5 ${collapsed ? "flex flex-col items-center" : ""}`}>
              <SectionTitle collapsed={collapsed} first={i === 0 && !isAdmin}>
                {inSecrets && g.section === "estate" ? "Secrets" : SECTION_TITLES[g.section]}
              </SectionTitle>
              <div className={`flex flex-col gap-0.5 ${collapsed ? "items-center" : ""}`}>
                {g.items.map((item) => (
                  // `end` on the overview link only: without it, "/" matches every route.
                  <MenuLink key={item.to} to={item.to} end={item.end} label={item.label} collapsed={collapsed} />
                ))}
              </div>
            </div>
          ))}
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
