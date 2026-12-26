import { lazy } from "react";
import { Navigate, useLocation } from "react-router";
import type { WebModule } from "./types.ts";

/*
  Every page is loaded only when it is first opened: each `lazy` import becomes its own file in
  the build, so signing in does not download the Analytics charts or the admin screens.
*/
const MyTeamsPage = lazy(() => import("../pages/MyTeamsPage.tsx").then((m) => ({ default: m.MyTeamsPage })));
const FindPage = lazy(() => import("../pages/FindPage.tsx").then((m) => ({ default: m.FindPage })));
const PackagePage = lazy(() => import("../pages/PackagePage.tsx").then((m) => ({ default: m.PackagePage })));
const VulnerabilitiesPage = lazy(() =>
  import("../pages/VulnerabilitiesPage.tsx").then((m) => ({ default: m.VulnerabilitiesPage })),
);
const AdvisoryDetailPage = lazy(() =>
  import("../pages/VulnerabilitiesPage.tsx").then((m) => ({ default: m.AdvisoryDetailPage })),
);
const MaliciousPage = lazy(() => import("../pages/MaliciousPage.tsx").then((m) => ({ default: m.MaliciousPage })));
const AdminVulnerabilitiesPage = lazy(() =>
  import("../pages/admin/AdminVulnerabilitiesPage.tsx").then((m) => ({ default: m.AdminVulnerabilitiesPage })),
);
const AdminMaliciousPage = lazy(() =>
  import("../pages/admin/AdminMaliciousPage.tsx").then((m) => ({ default: m.AdminMaliciousPage })),
);
const InventoryPage = lazy(() => import("../pages/InventoryPage.tsx").then((m) => ({ default: m.InventoryPage })));
const AnalyticsPage = lazy(() => import("../pages/AnalyticsPage.tsx").then((m) => ({ default: m.AnalyticsPage })));
const AdminReportsPage = lazy(() =>
  import("../pages/admin/AdminReportsPage.tsx").then((m) => ({ default: m.AdminReportsPage })),
);
const AutomaticEmailsPage = lazy(() =>
  import("../pages/admin/automatic-emails/AutomaticEmailsPage.tsx").then((m) => ({ default: m.AutomaticEmailsPage })),
);
const GroupsPage = lazy(() => import("../pages/GroupsPage.tsx").then((m) => ({ default: m.GroupsPage })));
const AdminDirectoryPage = lazy(() =>
  import("../pages/admin/AdminDirectoryPage.tsx").then((m) => ({ default: m.AdminDirectoryPage })),
);
const AdminRepositoryListPage = lazy(() =>
  import("../pages/admin/AdminRepositoryListPage.tsx").then((m) => ({ default: m.AdminRepositoryListPage })),
);
const AdminRepositoryPackagesPage = lazy(() =>
  import("../pages/admin/AdminRepositoryPackagesPage.tsx").then((m) => ({ default: m.AdminRepositoryPackagesPage })),
);
const AdminRepositoriesPage = lazy(() =>
  import("../pages/admin/AdminRepositoriesPage.tsx").then((m) => ({ default: m.AdminRepositoriesPage })),
);
const AdminSecretScanningPage = lazy(() =>
  import("../pages/admin/AdminSecretScanningPage.tsx").then((m) => ({ default: m.AdminSecretScanningPage })),
);
const secretsPage = (name: "SecretsFindingsPage" | "SecretsProjectsPage" | "SecretsProjectPage") =>
  lazy(() => import("../pages/SecretsPages.tsx").then((m) => ({ default: m[name] })));
const SecretsOneOffPage = lazy(() => import("../pages/SecretsOneOffPage.tsx").then((m) => ({ default: m.SecretsOneOffPage })));
const SecretsTrendsPage = lazy(() => import("../pages/SecretsTrendsPage.tsx").then((m) => ({ default: m.SecretsTrendsPage })));
const SecretsOverviewPage = lazy(() => import("../pages/SecretsPages.tsx").then((m) => ({ default: m.SecretsOverviewPage })));
const SecretsFindingsPage = secretsPage("SecretsFindingsPage");
const SecretsProjectsPage = secretsPage("SecretsProjectsPage");
const SecretsProjectPage = secretsPage("SecretsProjectPage");
const GroupDetailPage = lazy(() => import("../pages/GroupDetailPage.tsx").then((m) => ({ default: m.GroupDetailPage })));

/**
 * Every module the web interface knows, in menu order. The ids match the server's list.
 *
 * Adding a module is adding it here; Layout.tsx, main.tsx and the admin layouts read this list
 * and name no module themselves.
 */
export const WEB_MODULES: readonly WebModule[] = [
  {
    // Always on: the server has no switch for it, so it is always in the enabled list.
    id: "developer",
    nav: [
      { to: "/my-teams", label: "My Teams", section: "you", visibleTo: (u) => u.isTeamLead === true || u.role === "admin" },
    ],
    routes: [
      // My Projects was folded into Projects after 0.8.0: old links and bookmarks land there.
      { path: "/my-projects", element: <ToProjects /> },
      { path: "/my-teams", element: <MyTeamsPage /> },
      { path: "/find", element: <FindPage /> },
      { path: "/packages/:ecosystem/:name", element: <PackagePage /> },
    ],
  },
  {
    id: "organisation",
    nav: [{ to: "/groups", label: "Groups", section: "estate" }],
    routes: [
      { path: "/groups", element: <GroupsPage /> },
      { path: "/groups/:id", element: <GroupDetailPage /> },
    ],
  },
  {
    id: "vulnerabilities",
    nav: [{ to: "/vulnerabilities", label: "Vulnerabilities", section: "estate" }],
    routes: [
      { path: "/vulnerabilities", element: <VulnerabilitiesPage /> },
      { path: "/vulnerabilities/:vulnerabilityId", element: <AdvisoryDetailPage /> },
    ],
    // Each page renders its own "not assessed" state, which says more than a generic one.
    pagesExplainDisabled: true,
    adminPages: [
      { path: "vulnerabilities", label: "Vulnerability Scanning", element: <AdminVulnerabilitiesPage />, section: "scanners" },
    ],
    adminRedirects: [{ from: "vulnerabilities", to: "/admin/scanners/vulnerabilities" }],
  },
  {
    id: "malicious",
    nav: [{ to: "/malicious", label: "Malicious Pkgs", section: "estate" }],
    routes: [{ path: "/malicious", element: <MaliciousPage /> }],
    pagesExplainDisabled: true,
    adminPages: [
      { path: "malicious", label: "Malicious Packages", element: <AdminMaliciousPage />, section: "scanners" },
    ],
    adminRedirects: [{ from: "malicious", to: "/admin/scanners/malicious" }],
  },
  {
    id: "reports",
    nav: [
      { to: "/inventory", label: "Inventory", section: "reports" },
      { to: "/analytics", label: "Analytics", section: "reports" },
    ],
    routes: [
      { path: "/inventory", element: <InventoryPage /> },
      { path: "/analytics", element: <AnalyticsPage /> },
    ],
    // Past reports stay reachable while the module is off.
    adminPages: [{ path: "reports", label: "Reports", element: <AdminReportsPage /> }],
  },
  {
    id: "automatic-emails",
    adminPages: [{ path: "automatic-emails", label: "Automatic Emails", element: <AutomaticEmailsPage /> }],
  },
  {
    id: "directory",
    // Set up and tested while the module is off, so its page is always reachable.
    adminPages: [{ path: "directory", label: "Active Directory", element: <AdminDirectoryPage /> }],
  },
  {
    id: "repositories",
    adminPages: [
      { path: "repositories", label: "GitLab", element: <AdminRepositoriesPage /> },
      { path: "repository-list", label: "Repositories", element: <AdminRepositoryListPage /> },
      { path: "repository-list/:server/:repo", label: "Packages of a repository", element: <AdminRepositoryPackagesPage /> },
    ],
  },
  {
    id: "secrets",
    // The Secrets area has its own menu, reached by the SBOM | Secrets switch in the header.
    routes: [
      { path: "/secrets", element: <SecretsOverviewPage /> },
      { path: "/secrets/my-teams", element: <SecretsOverviewPage mine /> },
      { path: "/secrets/one-off", element: <SecretsOneOffPage /> },
      { path: "/secrets/trends", element: <SecretsTrendsPage /> },
      { path: "/secrets/findings", element: <SecretsFindingsPage /> },
      { path: "/secrets/projects", element: <SecretsProjectsPage /> },
      { path: "/secrets/projects/:id", element: <SecretsProjectPage /> },
      // The Repositories page was folded into Projects (0.12.0); old links land there.
      { path: "/secrets/repositories", element: <Navigate to="/secrets/projects" replace /> },
    ],
    // The switch lives on this page, so it is reachable while the module is off.
    adminPages: [
      { path: "secrets", label: "Secret Scanning", element: <AdminSecretScanningPage />, section: "scanners" },
    ],
  },
];

/** Sends an old /my-projects link to Projects, keeping its query (the environment, a search). */
function ToProjects() {
  const { search } = useLocation();
  return <Navigate to={`/projects${search}`} replace />;
}
