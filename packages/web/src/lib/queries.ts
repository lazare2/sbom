import { useQueries, useQuery, type UseQueryOptions } from "@tanstack/react-query";
import { DEFAULT_ROLE_LABELS } from "@sbom/shared";
import { REPOSITORY_SEARCH_MIN_CHARS } from "@sbom/shared";
import type {
  RoleKey,
  SecretRulesState,
  SecretScanningSettings,
  SecretFindingDetail,
  SecretFindingsPage,
  SecretFindingsQuery,
  SecretListQuery,
  SecretProjectDetail,
  SecretProjectsPage,
  SecretRepositoriesPage,
  SecretsAccess,
  OneOffFindingsPage,
  OneOffScan,
  SecretGroupHit,
  SecretGroupsPreview,
  SecretScanGroup,
  SecretsOverview,
  SecretTrends,
  SecretTrendsQuery,
  RoleLabelsResponse,
  RolesOverviewResponse,
  UserRoles,
  ActionPlanResponse,
  FindResults,
  PackageRecommendation,
  VersionCheck,
  MyTeam,
  SignInPage,
  MyTeamsIndex,
  MyTeamsResponse,
  TargetDates,
  AttentionSettings,
  ModuleListResponse,
  InventoryReport,
  PackageDetail,
  PackageSearchResult,
  AccessRequestList,
  ApiAccessInfo,
  ApiTokenSummary,
  ApiTokenWithOwner,
  AccessRequestStatus,
  AdvisoryImpact,
  AdvisorySummary,
  AnalyticsReport,
  ManagementReport,
  ProjectInEnvironmentDetail,
  ProjectGroupDetail,
  ProjectGroupSummary,
  ProjectDetail,
  ProjectMatrix,
  PromotionDiff,
  ProjectRef,
  ProjectInEnvironment,
  AttributeDefinition,
  ApiErrorEntry,
  ApiErrorLogSummary,
  AuditLogEntry,
  BulkSearchResult,
  ComponentRef,
  ScanComponentEntry,
  ComponentSearchHit,
  ComponentSuggestion,
  DashboardStats,
  EcosystemBreakdownEntry,
  Environment,
  EnvironmentComparison,
  GroupAdvisory,
  IngestTokenSummary,
  ProjectScansResponse,
  NameMatchMode,
  Paginated,
  PlatformBreakdown,
  RemovedComponent,
  SavedPackageList,
  MaliciousFinding,
  MaliciousFindingDetail,
  MaliciousStatus,
  MaliciousSummary,
  ScanDiff,
  ScanSummary,
  SessionUser,
  SortDirection,
  SuppressionSummary,
  TopComponentEntry,
  UserProjectAccess,
  OidcSettings,
  ProjectAccessPreview,
  PreviewUserProjectAccess,
  UserSummary,
  VulnBreakdown,
  VulnDbUpdateAttempt,
  VulnerabilityFinding,
  VulnerabilityReport,
  FixSourcesStatus,
  VulnProviderSettings,
  VulnScanStatus,
  CoverageReport,
  PlatformSettings,
  ReportRunSummary,
  MailServerSettings,
  FixRecommendationReport,
  SquadDetail,
  SquadSettings,
  SquadSummary,
  TribeDetail,
  TribeSummary,
} from "@sbom/shared";
import type { componentSearchSort } from "@sbom/shared";
import { api, toQueryString } from "./api.ts";
import { environmentApi, projectApi } from "./projectPaths.ts";

/**
 * Query keys are structured as [entity, scope, params] so an invalidation can
 * target a whole entity or one exact request.
 */
export const queryKeys = {
  me: ["auth", "me"] as const,
  attributeDefinitions: ["attribute-definitions"] as const,
  projects: (params: Record<string, unknown>) => ["projects", "list", params] as const,
  groups: (params: Record<string, unknown>) => ["groups", "list", params] as const,
  group: (id: string) => ["groups", "detail", id] as const,
  groupAdvisories: (id: string, params: Record<string, unknown>) =>
    ["groups", id, "advisories", params] as const,
  project: (id: string) => ["projects", "detail", id] as const,
  projectComponents: (id: string, params: Record<string, unknown>) =>
    ["projects", id, "components", params] as const,
  projectEcosystems: (id: string) => ["projects", id, "ecosystems"] as const,
  projectScans: (id: string, params: Record<string, unknown>) =>
    ["projects", id, "scans", params] as const,
  attributeValues: (key: string) => ["projects", "attribute-values", key] as const,
  scan: (id: string) => ["scans", "detail", id] as const,
  scanComponents: (id: string, params: Record<string, unknown>) => ["scans", id, "components", params] as const,
  componentSearch: (params: Record<string, unknown>) => ["components", "search", params] as const,
  componentSuggest: (q: string) => ["components", "suggest", q] as const,
  componentEcosystems: ["components", "ecosystems"] as const,
  componentVersions: (name: string) => ["components", "versions", name] as const,
  packageSearch: (params: Record<string, unknown>) => ["components", "packages", params] as const,
  packageDetail: (params: Record<string, unknown>) => ["components", "packages", "detail", params] as const,
  inventoryReport: (params: Record<string, unknown>) => ["inventory", "report", params] as const,
  recentScans: (limit: number) => ["scans", "recent", limit] as const,
  maliciousStatus: ["malicious", "status"] as const,
  maliciousList: (params: Record<string, unknown>) => ["malicious", "list", params] as const,
  maliciousFinding: (id: string) => ["malicious", "detail", id] as const,
  dashboardMalicious: ["dashboard", "malicious"] as const,
  projectDiff: (id: string, params: Record<string, unknown>) =>
    ["projects", id, "diff", params] as const,
  projectRemoved: (id: string, params: Record<string, unknown>) =>
    ["projects", id, "removed", params] as const,
  dashboardStats: ["dashboard", "stats"] as const,
  dashboardEcosystems: ["dashboard", "ecosystems"] as const,
  dashboardPlatforms: ["dashboard", "platforms"] as const,
  dashboardTopComponents: (params: Record<string, unknown>) =>
    ["dashboard", "top-components", params] as const,
  analyticsReport: (periodDays: number, filter: Record<string, unknown>) =>
    ["analytics", "report", periodDays, filter] as const,
  managementReport: (params: Record<string, unknown>) => ["analytics", "management", params] as const,
  bulkSearch: (id: string, params: Record<string, unknown>) =>
    ["components", "bulk-search", id, params] as const,
  bulkSearchLists: ["components", "bulk-search", "recent"] as const,
  users: (params: Record<string, unknown>) => ["admin", "users", params] as const,
  /*
    Environments sit outside the "admin" namespace even though only an admin can write
    them, because the switcher reads the same list on every page. Under "admin" it would be
    dropped by an admin-wide invalidation and refetched on a page that has nothing to do
    with administration.
  */
  environments: ["environments"] as const,
  userProjectAccess: (id: string) => ["admin", "user-project-access", id] as const,
  oidcSettings: () => ["admin", "oidc-settings"] as const,
  oidcEnabled: () => ["auth", "oidc-enabled"] as const,
  accessRequests: (status: string) => ["admin", "access-requests", status] as const,
  apiAccess: ["auth", "api-access"] as const,
  apiTokens: ["auth", "api-tokens"] as const,
  allApiTokens: ["admin", "api-tokens"] as const,
  userProjectAccessPreview: (id: string, candidate: unknown) =>
    ["admin", "user-project-access-preview", id, candidate] as const,
  environmentComparison: ["admin", "environment-comparison"] as const,
  auditLog: (params: Record<string, unknown>) => ["admin", "audit-log", params] as const,
  apiErrors: (params: Record<string, unknown>) => ["admin", "errors", params] as const,
  apiErrorSummary: ["admin", "errors", "summary"] as const,
  ingestTokens: ["admin", "ingest-tokens"] as const,
  // --- modules ---
  modules: ["modules"] as const,
  // --- developer view ---
  actionPlan: (id: string) => ["developer", "action-plan", id] as const,
  // --- vulnerabilities ---
  vulnStatus: ["vuln", "status"] as const,
  platformSettings: ["admin", "settings"] as const,
  attentionSettings: ["admin", "settings", "attention"] as const,
  coverageGaps: (limit: number) => ["analytics", "coverage", limit] as const,
  reportSettings: ["admin", "reports", "settings"] as const,
  reportRuns: ["admin", "reports", "list"] as const,
  vulnAdminStatus: ["admin", "vuln", "status"] as const,
  vulnHistory: (limit: number) => ["admin", "vuln", "history", limit] as const,
  vulnSuppressions: ["admin", "vuln", "suppressions"] as const,
  dashboardVulnerabilities: (vulnFilter: Record<string, string>) =>
    ["dashboard", "vulnerabilities", vulnFilter] as const,
  advisorySearch: (params: Record<string, unknown>) => ["vuln", "advisories", params] as const,
  advisoryImpact: (id: string) => ["vuln", "advisory", id] as const,
  fixRecommendations: (id: string, params: Record<string, unknown>) =>
    ["projects", id, "vulnerabilities", "recommendations", params] as const,
  squads: ["admin", "squads"] as const,
  squad: (id: string) => ["admin", "squads", id] as const,
  squadSettings: ["admin", "squad-settings"] as const,
  tribes: ["admin", "tribes"] as const,
  tribe: (id: string) => ["admin", "tribes", id] as const,
  userSquads: (id: string) => ["admin", "user-squads", id] as const,
};

// --- auth ------------------------------------------------------------------

export interface ScanDetailResponse extends ScanSummary {
  projectName: string;
  projectStatus: string;
  specVersion: string | null;
  serialNumber: string | null;
  ingestTokenName: string | null;
  sbomSha256: string;
  /** Free-text reason recorded with a manual upload. Null for CI scans. */
  uploadNote: string | null;
  previousScanId: string | null;
  nextScanId: string | null;
}

export interface ProjectComponentsResponse extends Paginated<ScanComponentEntry> {
  scanId: string | null;
  /** Null when this build's SBOM has never had a location pass. See ComponentLocationCell. */
  locationsExtractedAt: string | null;
  dependenciesExtractedAt: string | null;
}

export interface ComponentSearchResponse extends Paginated<ComponentSearchHit> {
  truncated: boolean;
  matchedComponents: number;
}

export interface EcosystemCount {
  ecosystem: string;
  count: number;
}

export interface ComponentVersionUsage {
  componentId: string;
  version: string | null;
  ecosystem: string;
  currentProjects: number;
  totalProjects: number;
}

// --- hooks -----------------------------------------------------------------

export function useAttributeDefinitions(includeInactive = false) {
  return useQuery({
    queryKey: [...queryKeys.attributeDefinitions, includeInactive],
    queryFn: async () => {
      const result = await api.get<{ definitions: AttributeDefinition[] }>(
        `/attribute-definitions${includeInactive ? "?includeInactive=true" : ""}`,
      );
      /*
        The seeded "Severity" attribute reads as a vulnerability severity next to the real ones,
        so everywhere it is shown it says what it means: how important the project is to the
        business. A label only - the stored definition is untouched, and Administration ->
        Attributes (which asks with includeInactive) shows and edits it as stored. An
        administrator who renamed it keeps their own name.
      */
      if (includeInactive) return result;
      return {
        definitions: result.definitions.map((d) =>
          d.key === "severity" && d.label === "Severity" ? { ...d, label: "Business importance" } : d,
        ),
      };
    },
    // Near-static during a session: these change only when an admin edits them,
    // and that edit invalidates this key explicitly.
    staleTime: 10 * 60 * 1000,
    select: (data) => data.definitions,
  });
}

export function useProjects(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.projects(params),
    queryFn: () => api.get<Paginated<ProjectInEnvironment>>(`${environmentApi("/projects")}${toQueryString(params)}`),
    // Keeps the previous page visible while the next one loads, so paging and
    // filtering don't flash an empty table.
    placeholderData: (previous) => previous,
  });
}

/**
 * EVERY project matching `params`, page by page, for pickers that search on the client.
 *
 * A picker that loads one page and then filters it silently hides whatever fell past that page,
 * which is how the group membership popup came to "miss" projects. 200 per request is the
 * API's maximum; the loop stops at the reported total.
 */
export function useAllProjects(params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: [...queryKeys.projects(params), "all"],
    enabled,
    queryFn: async () => {
      const items: ProjectInEnvironment[] = [];
      for (let page = 1; page <= 500; page++) {
        const res = await api.get<Paginated<ProjectInEnvironment>>(
          `${environmentApi("/projects")}${toQueryString({ ...params, page, pageSize: 200 })}`,
        );
        items.push(...res.items);
        if (page >= res.totalPages || res.items.length === 0) break;
      }
      return items;
    },
  });
}

/**
 * Every group, for the list page and for the filter dropdowns that offer them.
 *
 * A larger page size than the tables use, because the common caller is a `<select>` that has
 * to contain every option to be correct - a paginated dropdown silently omitting the group
 * someone is looking for is worse than a long one.
 */
export function useGroups(params: Record<string, unknown> = { pageSize: 200 }) {
  return useQuery({
    queryKey: queryKeys.groups(params),
    queryFn: () => api.get<Paginated<ProjectGroupSummary>>(`/groups${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

export function useGroup(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.group(id ?? ""),
    queryFn: () => api.get<{ group: ProjectGroupDetail }>(`/groups/${id}`),
    enabled: Boolean(id),
    select: (data) => data.group,
  });
}

export function useGroupAdvisories(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.groupAdvisories(id ?? "", params),
    queryFn: () => api.get<Paginated<GroupAdvisory>>(`/groups/${id}/advisories${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useProject(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.project(id ?? ""),
    queryFn: () => api.get<ProjectInEnvironmentDetail>(projectApi(id!)),
    enabled: Boolean(id),
  });
}

export function useProjectComponents(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.projectComponents(id ?? "", params),
    queryFn: () =>
      api.get<ProjectComponentsResponse>(`${projectApi(id!, "/components")}${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useProjectEcosystems(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.projectEcosystems(id ?? ""),
    queryFn: () => api.get<{ ecosystems: EcosystemCount[] }>(`${projectApi(id!, "/ecosystems")}`),
    enabled: Boolean(id),
    select: (data) => data.ecosystems,
  });
}

export function useProjectScans(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.projectScans(id ?? "", params),
    queryFn: () => api.get<Paginated<ScanSummary>>(`${projectApi(id!, "/scans")}${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useAttributeValues(key: string) {
  return useQuery({
    queryKey: queryKeys.attributeValues(key),
    queryFn: () => api.get<{ values: string[] }>(environmentApi(`/attribute-values/${key}`)),
    staleTime: 5 * 60 * 1000,
    select: (data) => data.values,
  });
}

export function useScan(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.scan(id ?? ""),
    queryFn: () => api.get<ScanDetailResponse>(`/scans/${id}`),
    enabled: Boolean(id),
  });
}

export function useScanComponents(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.scanComponents(id ?? "", params),
    queryFn: () => api.get<Paginated<ScanComponentEntry>>(`/scans/${id}/components${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useComponentSearch(
  params: Record<string, unknown>,
  options: { enabled?: boolean } = {},
) {
  return useQuery({
    queryKey: queryKeys.componentSearch(params),
    queryFn: () => api.get<ComponentSearchResponse>(`/components/search${toQueryString(params)}`),
    enabled: options.enabled ?? true,
    placeholderData: (previous) => previous,
  });
}

/** Package-first search: one row per package per estate. */
export function usePackageSearch(params: Record<string, unknown>, options: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: queryKeys.packageSearch(params),
    queryFn: () => api.get<PackageSearchResult>(`/components/packages${toQueryString(params)}`),
    enabled: options.enabled ?? true,
    placeholderData: (previous) => previous,
  });
}

/** One package in one estate: versions and every project that uses or used it. */
export function usePackageDetail(params: { name: string; ecosystem: string; environment: string; includeInactive?: boolean }) {
  return useQuery({
    queryKey: queryKeys.packageDetail(params),
    queryFn: () => api.get<PackageDetail>(`/components/packages/detail${toQueryString(params)}`),
  });
}

export function useComponentSuggestions(q: string) {
  return useQuery({
    queryKey: queryKeys.componentSuggest(q),
    queryFn: () => api.get<{ suggestions: ComponentSuggestion[] }>(`/components/suggest?q=${encodeURIComponent(q)}`),
    // The endpoint requires 2+ characters; asking sooner would just 400.
    enabled: q.trim().length >= 2,
    select: (data) => data.suggestions,
    staleTime: 60 * 1000,
  });
}

export function useComponentEcosystems() {
  return useQuery({
    queryKey: queryKeys.componentEcosystems,
    queryFn: () => api.get<{ ecosystems: EcosystemCount[] }>("/components/ecosystems"),
    staleTime: 5 * 60 * 1000,
    select: (data) => data.ecosystems,
  });
}

export function useComponentVersions(name: string | undefined) {
  return useQuery({
    queryKey: queryKeys.componentVersions(name ?? ""),
    queryFn: () =>
      api.get<{ name: string; versions: ComponentVersionUsage[] }>(
        `/components/versions?name=${encodeURIComponent(name ?? "")}`,
      ),
    enabled: Boolean(name),
    select: (data) => data.versions,
  });
}

export function useRecentScans(limit = 15) {
  return useQuery({
    queryKey: queryKeys.recentScans(limit),
    queryFn: () =>
      api.get<{ scans: Array<ScanSummary & { projectName: string }> }>(`/scans/recent?limit=${limit}`),
    select: (data) => data.scans,
  });
}

// --- diff ------------------------------------------------------------------

export interface RemovedComponentsResponse extends Paginated<RemovedComponent> {
  latestScanId: string | null;
}

export function useProjectDiff(
  id: string | undefined,
  params: Record<string, unknown>,
  options: { enabled?: boolean } = {},
) {
  return useQuery({
    queryKey: queryKeys.projectDiff(id ?? "", params),
    queryFn: () => api.get<ScanDiff>(`${projectApi(id!, "/diff")}${toQueryString(params)}`),
    enabled: Boolean(id) && (options.enabled ?? true),
    // A diff against a fixed pair of scans can never change: scans are
    // append-only and their component sets are immutable once written.
    staleTime: 5 * 60 * 1000,
    // "No earlier build to compare with" is a 400 that retrying cannot fix.
    retry: false,
  });
}

export function useRemovedComponents(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.projectRemoved(id ?? "", params),
    queryFn: () =>
      api.get<RemovedComponentsResponse>(`${projectApi(id!, "/removed-components")}${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

// --- dashboard -------------------------------------------------------------

export function useDashboardStats() {
  return useQuery({
    queryKey: queryKeys.dashboardStats,
    queryFn: () => api.get<DashboardStats>("/dashboard/stats"),
    staleTime: 60 * 1000,
  });
}

/**
 * OS and runtime counts across current builds.
 *
 * Serves both the dashboard card and the projects-list filter dropdowns, so
 * the two can never disagree about which platforms exist.
 */
export function usePlatformBreakdown() {
  return useQuery({
    queryKey: queryKeys.dashboardPlatforms,
    queryFn: () => api.get<PlatformBreakdown>("/dashboard/platforms"),
    staleTime: 5 * 60 * 1000,
  });
}

export function useDashboardEcosystems() {
  return useQuery({
    queryKey: queryKeys.dashboardEcosystems,
    queryFn: () => api.get<{ ecosystems: EcosystemBreakdownEntry[] }>("/dashboard/ecosystems"),
    staleTime: 5 * 60 * 1000,
    select: (data) => data.ecosystems,
  });
}

export function useTopComponents(params: { limit?: number; groupByName?: boolean }) {
  const query = { limit: params.limit, groupByName: params.groupByName ? "true" : undefined };
  return useQuery({
    queryKey: queryKeys.dashboardTopComponents(query),
    queryFn: () => api.get<{ components: TopComponentEntry[] }>(`/dashboard/top-components${toQueryString(query)}`),
    staleTime: 5 * 60 * 1000,
    select: (data) => data.components,
  });
}

// --- bulk package list search ----------------------------------------------

/** The saved-list response, which also echoes back the text that was submitted. */
export interface BulkSearchResponse extends BulkSearchResult {
  input: string;
}

export interface BulkSearchOptions {
  scope: "current" | "historical" | "all";
  view: "rollup" | "matches";
  includeInactive: boolean;
  /** Exact by default here, unlike the single search - see bulkOptionsSchema. */
  match: NameMatchMode;
  sortBy: (typeof componentSearchSort)["fields"][number];
  sortDir: SortDirection;
  page: number;
  /** Environments to search; empty means every one the reader can see. */
  environments: string[];
}

function bulkParams(options: BulkSearchOptions): Record<string, unknown> {
  return {
    // Omitted rather than sent empty: the API reads an absent selection as every environment.
    environments: options.environments.length > 0 ? options.environments : undefined,
    scope: options.scope,
    view: options.view,
    includeInactive: options.includeInactive || undefined,
    match: options.match,
    sortBy: options.sortBy,
    sortDir: options.sortDir,
    page: options.page,
    pageSize: 100,
  };
}

/**
 * Results for a saved list.
 *
 * Always a GET against the stored list, never the POST response - which is why
 * submitting navigates to `/search/list/:id` first. One read path means a freshly
 * submitted list and a link opened by a colleague render through identical code,
 * so the shared case cannot rot while the fresh one keeps working.
 */
export function useBulkSearch(id: string | undefined, options: BulkSearchOptions) {
  const params = bulkParams(options);
  return useQuery({
    queryKey: queryKeys.bulkSearch(id ?? "", params),
    queryFn: () => api.get<BulkSearchResponse>(`/components/bulk-search/${id}${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
    // A list against a moving estate: worth refetching on navigation rather than
    // showing a result that predates the last few scans.
    staleTime: 30 * 1000,
    retry: false,
  });
}

/** Recently submitted lists, so a colleague's audit is one click rather than a re-paste. */
export function useRecentPackageLists() {
  return useQuery({
    queryKey: queryKeys.bulkSearchLists,
    queryFn: () => api.get<{ lists: SavedPackageList[] }>("/components/bulk-search?limit=8"),
    select: (data) => data.lists,
    staleTime: 60 * 1000,
  });
}

/** Excel workbook for a saved list. A plain link, so the browser does the download. */
export function bulkSearchXlsxUrl(id: string, options: BulkSearchOptions): string {
  // Everything that decides the rows on screen, so the file holds what the reader is looking at.
  const params = {
    scope: options.scope,
    includeInactive: options.includeInactive || undefined,
    match: options.match,
    environments: options.environments.length > 0 ? options.environments : undefined,
    sortBy: options.sortBy,
    sortDir: options.sortDir,
  };
  return `/api/v1/components/bulk-search/${id}/export.xlsx${toQueryString(params)}`;
}

// --- analytics -------------------------------------------------------------

/**
 * The whole report in one request.
 *
 * Deliberately not ten separate hooks. The PDF is rendered from a single
 * `analytics.report()` call, and if the page assembled itself from independent
 * requests then a scan arriving mid-load would give the screen a mix of two
 * moments - and the printed report a third. One payload, one instant.
 */
/** What the estate is made of, for the Inventory page. */
export function useInventoryReport(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.inventoryReport(params),
    queryFn: () => api.get<InventoryReport>(`/inventory/report${toQueryString(params)}`),
    staleTime: 60 * 1000,
    placeholderData: (previous) => previous,
  });
}

/** The management report: one period and the ones before it, from the nightly history. */
export function useManagementReport(params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: queryKeys.managementReport(params),
    queryFn: () => api.get<ManagementReport>(`/analytics/management${toQueryString(params)}`),
    // Built from end-of-day records, so it changes at most once a night.
    staleTime: 5 * 60 * 1000,
    placeholderData: (previous) => previous,
    enabled,
  });
}

/** The management report as a PDF, for the same settings as the page. Used as a plain link. */
export function managementReportPdfUrl(params: Record<string, unknown>): string {
  return `/api/v1/analytics/management.pdf${toQueryString(params)}`;
}

// --- admin -----------------------------------------------------------------

export function useUsers(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.users(params),
    queryFn: () => api.get<Paginated<UserSummary>>(`/admin/users${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

/**
 * The estates this account may read.
 *
 * Shares its key with the fetch inside `EnvironmentProvider`, so the switcher and the
 * admin screen are the same list rather than two that can disagree after a rename.
 */
export function useEnvironments() {
  return useQuery({
    queryKey: queryKeys.environments,
    queryFn: () => api.get<{ environments: Environment[] }>("/environments"),
    staleTime: 5 * 60 * 1000,
  });
}

/**
 * Whether the organization sign-in button should be offered. Readable without a session.
 *
 * A boolean and nothing else, which is why it is safe to call from the sign-in page before
 * anybody is authenticated.
 */
export function useOidcEnabled() {
  return useQuery({
    queryKey: queryKeys.oidcEnabled(),
    queryFn: () => api.get<{ enabled: boolean; adPassword?: boolean }>("/auth/oidc/enabled"),
    staleTime: 5 * 60 * 1000,
  });
}

/** The single sign-on connection, never its secret. Admin only. */
export function useOidcSettings() {
  return useQuery({
    queryKey: queryKeys.oidcSettings(),
    queryFn: () => api.get<OidcSettings>("/admin/auth/oidc"),
  });
}

/**
 * People the directory authenticated who have no account here. Admin only.
 *
 * Polled on an interval, unlike most of this file. The rows arrive because somebody tried to
 * sign in while an administrator happened to have this screen open, and a queue that only
 * updates on a reload is a queue whose badge is wrong for as long as the tab stays put.
 */
/** Admin > Users > Sign-ins: the sign-in log, a page at a time. */
export function useSignIns(params: Record<string, unknown>) {
  return useQuery({
    queryKey: ["admin", "sign-ins", params],
    queryFn: () => api.get<SignInPage>(`/admin/sign-ins${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

export function useAccessRequests(status: AccessRequestStatus = "pending") {
  return useQuery({
    queryKey: queryKeys.accessRequests(status),
    queryFn: () =>
      api.get<AccessRequestList>(`/admin/access-requests?status=${encodeURIComponent(status)}`),
    refetchInterval: 60_000,
  });
}

/** Which groups and projects one account may see. Admin only. */
export function useUserProjectAccess(id: string | null) {
  return useQuery({
    queryKey: queryKeys.userProjectAccess(id ?? ""),
    queryFn: () => api.get<UserProjectAccess>(`/admin/users/${id}/project-access`),
    enabled: id !== null,
  });
}

/**
 * What a candidate grant set would reach, scored while it is still being edited.
 *
 * Keyed on the candidate rather than on the account, so every tick asks the server again and
 * the figure on screen always describes the boxes as they stand. The saved figure cannot do
 * this: it only moves after the write, which makes a correct grant and a failed one look
 * identical until the modal is reopened.
 *
 * The previous answer is held while the next is in flight. Blanking it on each tick makes the
 * number flicker, and a number that flickers is one an administrator stops reading.
 */
export function useProjectAccessPreview(
  id: string | null,
  candidate: PreviewUserProjectAccess,
  enabled: boolean,
) {
  return useQuery({
    queryKey: queryKeys.userProjectAccessPreview(id ?? "", candidate),
    queryFn: () =>
      api.post<ProjectAccessPreview>(
        `/admin/users/${id}/project-access/preview`,
        candidate,
      ),
    enabled: id !== null && enabled,
    placeholderData: (previous) => previous,
  });
}

/**
 * The groups and projects an administrator can grant.
 *
 * Both are platform-wide: a group is a set of projects, and a project covers every
 * environment it is deployed to, so neither list depends on the selected environment.
 *
 * The search term goes to the server. The page size is a cap, not a total, so filtering in the
 * browser would search only the first page and silently miss the project being looked for
 * exactly when there are enough projects to need a search.
 */
const GRANT_PAGE_SIZE = 500;

export function useGrantableScope(projectSearch = "") {
  const search = projectSearch.trim();
  const groups = useQuery({
    queryKey: queryKeys.groups({ pageSize: 200, grant: true }),
    queryFn: () => api.get<Paginated<ProjectGroupSummary>>(`/groups${toQueryString({ pageSize: 200 })}`),
    staleTime: 60 * 1000,
  });
  const projects = useQuery({
    queryKey: ["projects", { search, limit: GRANT_PAGE_SIZE }] as const,
    queryFn: () =>
      api.get<{ projects: ProjectRef[] }>(
        `/projects${toQueryString({ limit: GRANT_PAGE_SIZE + 1, ...(search === "" ? {} : { q: search }) })}`,
      ),
    staleTime: 60 * 1000,
    // Keeps the previous list on screen while a new term is in flight.
    placeholderData: (previous: { projects: ProjectRef[] } | undefined) => previous,
  });
  const list = projects.data?.projects ?? [];
  return {
    groups: groups.data?.items ?? [],
    projects: list.slice(0, GRANT_PAGE_SIZE),
    isLoading: groups.isLoading || projects.isLoading,
    /*
      Surfaced rather than swallowed: a failed request leaves both lists empty, and an empty
      list reads as "there is nothing to grant", a statement about the estate made on the
      strength of a request that failed.
    */
    error: groups.error ?? projects.error ?? null,
    truncated: (groups.data?.total ?? 0) > 200 || list.length > GRANT_PAGE_SIZE,
    searching: search !== "",
  };
}

/**
 * The "Environments overview" page: every visible project, one cell per environment.
 */
export function useProjectMatrix(params: { q?: string; squad?: string }, enabled = true) {
  return useQuery({
    queryKey: ["environments", "overview", params] as const,
    queryFn: () => api.get<ProjectMatrix>(`/environments/overview${toQueryString(params)}`),
    enabled,
    placeholderData: (previous: ProjectMatrix | undefined) => previous,
  });
}

/** One project across its environments: each build, and its findings listed once. */
export function useProjectDetail(projectId: string | undefined) {
  return useQuery({
    queryKey: ["projects", projectId] as const,
    queryFn: () => api.get<ProjectDetail>(`/projects/${projectId}`),
    enabled: !!projectId,
  });
}

/** What deploying `from`'s build to `to` would change. */
export function usePromotionDiff(projectId: string | undefined, from: string | null, to: string | null) {
  return useQuery({
    queryKey: ["projects", projectId, "promotion", from, to] as const,
    queryFn: () => api.get<PromotionDiff>(`/projects/${projectId}/deploy-diff${toQueryString({ from: from!, to: to! })}`),
    enabled: !!projectId && !!from && !!to && from !== to,
  });
}

/**
 * Where the API is, and how many live tokens the caller holds.
 *
 * The base URL comes from the server rather than from `window.location`, because it is the
 * address a script on another machine has to use. Deriving it in the browser would hand
 * somebody `localhost` whenever they happened to open the UI that way.
 */
export function useApiAccess() {
  return useQuery({
    queryKey: queryKeys.apiAccess,
    queryFn: () => api.get<ApiAccessInfo>("/auth/api-access"),
  });
}

/** The caller's own tokens. Never the secrets - the server stores only hashes. */
export function useApiTokens() {
  return useQuery({
    queryKey: queryKeys.apiTokens,
    queryFn: () => api.get<{ tokens: ApiTokenSummary[] }>("/auth/api-tokens"),
  });
}

/** Every token on the platform, with its owner. Admin only. */
export function useAllApiTokens() {
  return useQuery({
    queryKey: queryKeys.allApiTokens,
    queryFn: () => api.get<{ tokens: ApiTokenWithOwner[] }>("/admin/api-tokens"),
  });
}

/** Every estate's figures side by side. Admin only, and never summed - see the API. */
export function useEnvironmentComparison() {
  return useQuery({
    queryKey: queryKeys.environmentComparison,
    queryFn: () => api.get<EnvironmentComparison>("/admin/environments/comparison"),
  });
}

/** Which vulnerability database is active, and how to reach it. Never carries the token. */
export function useVulnProvider() {
  return useQuery({
    queryKey: ["admin", "vuln-provider"] as const,
    queryFn: () => api.get<VulnProviderSettings>("/admin/vuln/provider"),
  });
}

/** The sources of fixes besides the scanners, and how far they are read. */
export function useFixSources() {
  return useQuery({
    queryKey: ["admin", "fix-sources"] as const,
    queryFn: () => api.get<FixSourcesStatus>("/admin/vuln/fix-sources"),
    refetchInterval: (query) => {
      const d = query.state.data;
      return d?.working || d?.cve.loading ? 2_000 : d?.versions.public.asking || d?.versions.own.asking || (d?.publicVersions && d.versions.public.waiting > 0) || (d?.ownVersions && d.versions.own.waiting > 0) ? 5_000 : d && d.packages.done < d.packages.total ? 15_000 : false;
    },
  });
}

export function useAuditLog(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.auditLog(params),
    queryFn: () => api.get<Paginated<AuditLogEntry>>(`/admin/audit-log${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

/**
 * Requests the API refused or failed.
 *
 * Separate from the audit trail, which records what an administrator successfully did. This
 * answers the other question: why a screen said no.
 */
export function useApiErrors(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.apiErrors(params),
    queryFn: () => api.get<Paginated<ApiErrorEntry>>(`/admin/errors${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

/** The counts above the list, so an empty log reads as good news rather than as a broken page. */
export function useApiErrorSummary() {
  return useQuery({
    queryKey: queryKeys.apiErrorSummary,
    queryFn: () => api.get<ApiErrorLogSummary>("/admin/errors/summary"),
  });
}

/** Each project's last scan in every environment, for Admin -> Projects. */
export function useLastScansEverywhere(projectIds: readonly string[]) {
  const ids = [...projectIds].sort();
  return useQuery({
    queryKey: ["admin", "project-scans", ids],
    queryFn: () => api.get<ProjectScansResponse>(`/admin/projects/scans${toQueryString({ project: ids })}`),
    enabled: ids.length > 0,
    select: (data) => data.projects,
    placeholderData: (previous) => previous,
  });
}

export function useIngestTokens() {
  return useQuery({
    queryKey: queryKeys.ingestTokens,
    queryFn: () => api.get<{ tokens: IngestTokenSummary[] }>("/admin/ingest-tokens"),
    select: (data) => data.tokens,
  });
}

// --- vulnerabilities --------------------------------------------------------

/**
 * Whether vulnerability data exists at all.
 *
 * The gate every other vulnerability view depends on, and the reason it has its own
 * endpoint outside the gated scope: with scanning off, the app has to render *no*
 * vulnerability UI rather than empty vulnerability UI. Nav items, tabs and dashboard
 * cards all branch on this.
 *
 * Kept fresh for a minute at a time: an admin enabling scanning should see the UI appear
 * without a reload, but this is fetched on nearly every page and does not need to be
 * revalidated on each one.
 */
export interface VulnStatusResponse {
  enabled: boolean;
  /** Which severities tables show as columns, chosen by an administrator. Absent from an older server. */
  severities?: import("@sbom/shared").SeverityDisplay;
  scannerAvailable: boolean | null;
  database: {
    present: boolean;
    builtAt: string | null;
    schemaVersion: string | null;
    valid: boolean;
    error: string | null;
    ageHours: number | null;
    path: string | null;
  } | null;
  coverage: { scanned: number; pending: number; neverChecked: number; sweeping: boolean; lastSweepFinishedAt: string | null } | null;
}

/** When Analytics flags a project as needing attention. */
export function useAttentionSettings() {
  return useQuery({
    queryKey: queryKeys.attentionSettings,
    queryFn: () => api.get<{ settings: AttentionSettings }>("/admin/settings/attention"),
  });
}

export function usePlatformSettings() {
  return useQuery({
    queryKey: queryKeys.platformSettings,
    queryFn: () => api.get<{ settings: PlatformSettings }>("/admin/settings"),
  });
}

/**
 * Scan coverage, without the rest of the analytics report.
 *
 * The overview shows which projects nobody is scanning; fetching the full report to
 * render one table would compute churn, fragmentation and every package ranking to throw
 * them away. Same server-side query as the report, so the two always agree.
 */
export function useCoverageGaps(limit = 8) {
  return useQuery({
    queryKey: queryKeys.coverageGaps(limit),
    queryFn: () => api.get<CoverageReport>(`/analytics/coverage?limit=${limit}`),
  });
}

/** The mail server and time zone. */
export function useReportSettings() {
  return useQuery({
    queryKey: queryKeys.reportSettings,
    queryFn: () => api.get<MailServerSettings>("/admin/reports/settings"),
  });
}

/**
 * Report history.
 *
 * Polled while a generation is in flight would be over-engineering: generating walks the
 * estate once and the mutation invalidates this on completion, so the table updates when
 * there is something new to show.
 */
export function useReportRuns() {
  return useQuery({
    queryKey: queryKeys.reportRuns,
    queryFn: () => api.get<{ items: ReportRunSummary[] }>("/admin/reports"),
  });
}

/**
 * Which modules exist and which are on. The menu and every module page read it, so it is kept
 * for a minute like the status endpoints it replaces for that purpose.
 */
export function useModules() {
  return useQuery({
    queryKey: queryKeys.modules,
    queryFn: () => api.get<ModuleListResponse>("/modules"),
    staleTime: 60_000,
  });
}

/** Administration -> Security -> Secret Scanning: the switch, and whether gitleaks is installed. */
export function useSecretScanning() {
  return useQuery({
    queryKey: ["admin", "secrets"],
    queryFn: () => api.get<SecretScanningSettings>("/admin/secrets"),
    refetchInterval: (q) => ((q.state.data?.queue.running ?? 0) + (q.state.data?.queue.waiting ?? 0) > 0 ? SECRETS_REFRESH_MS : false),
  });
}

/** Secret scanning's detection rules, for Administration. */
export function useSecretRules() {
  return useQuery({
    queryKey: ["admin", "secrets", "rules"],
    queryFn: () => api.get<SecretRulesState>("/admin/secrets/rules"),
  });
}

/** Whether the Secrets area is there for this person: the module is on and their role may see it. */
export function useSecretsAccess() {
  return useQuery({
    queryKey: ["secrets", "access"],
    queryFn: () => api.get<SecretsAccess>("/secrets-access"),
    staleTime: 60_000,
  });
}

/** Scans in progress refresh the Secrets pages every few seconds until they finish. */
const SECRETS_REFRESH_MS = 5_000;

export function useSecretsOverview(mine: boolean) {
  return useQuery({
    queryKey: ["secrets", "overview", mine],
    queryFn: () => api.get<SecretsOverview>(`/secrets/overview${toQueryString({ mine: mine ? "1" : undefined })}`),
  });
}

/** One-off scans; asked again every few seconds while one is waiting or running. */
export function useOneOffScans() {
  return useQuery({
    queryKey: ["secrets", "one-off"],
    queryFn: async () => (await api.get<{ scans: OneOffScan[] }>("/secrets/one-off")).scans,
    refetchInterval: (query) => (query.state.data?.some((s) => s.status === "waiting" || s.status === "running") ? 3_000 : false),
  });
}

export function useOneOffFindings(id: string | null, page: number) {
  return useQuery({
    queryKey: ["secrets", "one-off", id, "findings", page],
    queryFn: () => api.get<OneOffFindingsPage>(`/secrets/one-off/${id}/findings?page=${page}`),
    enabled: !!id,
  });
}

/** Whether the regular scans already cover a repository. */
export function useScannedRegularly(server: string | null, repository: number | null) {
  return useQuery({
    queryKey: ["secrets", "one-off", "regular", server, repository],
    queryFn: async () => (await api.get<{ scannedRegularly: boolean }>(`/secrets/one-off/regular?server=${server}&repository=${repository}`)).scannedRegularly,
    enabled: !!server && repository !== null,
  });
}

export function useSecretGroupSearch(server: string | null, q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: ["admin", "secrets", "groups", server, term.toLowerCase()],
    queryFn: async () => (await api.get<{ groups: SecretGroupHit[] }>(`/admin/secrets/groups?server=${server}&q=${encodeURIComponent(term)}`)).groups,
    enabled: !!server && term.length >= REPOSITORY_SEARCH_MIN_CHARS,
    staleTime: 2 * 60_000,
    retry: false,
  });
}

/** What the chosen groups hold, asked from GitLab. */
export function useSecretGroupsPreview(groups: SecretScanGroup[], enabled: boolean) {
  return useQuery({
    queryKey: ["admin", "secrets", "groups", "preview", groups.map((g) => `${g.serverId}:${g.id}`)],
    queryFn: () => api.post<SecretGroupsPreview>("/admin/secrets/groups/preview", { groups }),
    enabled: enabled && groups.length > 0,
    staleTime: 2 * 60_000,
    retry: false,
    placeholderData: (previous) => previous,
  });
}

export function useSecretTrends(query: SecretTrendsQuery) {
  return useQuery({
    queryKey: ["secrets", "trends", query],
    queryFn: () => api.get<SecretTrends>(`/secrets/trends${toQueryString(query)}`),
    placeholderData: (previous) => previous,
  });
}

export function useSecretFindings(query: Partial<SecretFindingsQuery>) {
  return useQuery({
    queryKey: ["secrets", "findings", query],
    queryFn: () => api.get<SecretFindingsPage>(`/secrets/findings${toQueryString(query)}`),
    placeholderData: (previous) => previous,
  });
}

export function useSecretFinding(id: string | null) {
  return useQuery({
    queryKey: ["secrets", "finding", id],
    queryFn: () => api.get<SecretFindingDetail>(`/secrets/findings/${id}`),
    enabled: !!id,
  });
}

export function useSecretProjects(query: Partial<SecretListQuery>) {
  return useQuery({
    queryKey: ["secrets", "projects", query],
    queryFn: () => api.get<SecretProjectsPage>(`/secrets/projects${toQueryString(query)}`),
    placeholderData: (previous) => previous,
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.scanState === "running") ? SECRETS_REFRESH_MS : false),
  });
}

export function useSecretProject(id: string) {
  return useQuery({
    queryKey: ["secrets", "project", id],
    queryFn: () => api.get<SecretProjectDetail>(`/secrets/projects/${id}`),
    refetchInterval: (q) => (q.state.data?.repositories.some((r) => r.scanState === "running") ? SECRETS_REFRESH_MS : false),
  });
}

export function useSecretRepositories(query: Partial<SecretListQuery>) {
  return useQuery({
    queryKey: ["secrets", "repositories", query],
    queryFn: () => api.get<SecretRepositoriesPage>(`/secrets/repositories${toQueryString(query)}`),
    placeholderData: (previous) => previous,
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.scanState === "running") ? SECRETS_REFRESH_MS : false),
  });
}

/** How often a page asks again while recommended versions are being checked. */
const CHECKING_REFRESH_MS = 4_000;

/** A package's recommended version - the one every action plan names too. */
export function usePackageRecommendation(ecosystem: string, name: string) {
  return useQuery({
    queryKey: ["packages", "recommendation", ecosystem, name],
    queryFn: () => api.get<PackageRecommendation>(`/packages/recommendation${toQueryString({ ecosystem, name })}`),
    refetchInterval: (query) => (query.state.data?.checking ? CHECKING_REFRESH_MS : false),
  });
}

/** "Is this version safe to add?" Asked only when a version is submitted. */
export function useVersionCheck(ecosystem: string, name: string, version: string | null) {
  return useQuery({
    queryKey: ["packages", "check", ecosystem, name, version],
    queryFn: () => api.get<VersionCheck>(`/packages/check${toQueryString({ ecosystem, name, version })}`),
    enabled: version !== null && version !== "",
    staleTime: 5 * 60_000,
  });
}

/** One search box: projects, packages and vulnerabilities. */
export function useFind(q: string) {
  return useQuery({
    queryKey: ["find", q],
    queryFn: () => api.get<FindResults>(`/find${toQueryString({ q })}`),
    enabled: q.trim().length > 0,
  });
}

/** The squads the signed-in team lead leads. */
/** The squads My Teams lists; each report is fetched on its own with `useMyTeam`. */
export function useMyTeamsIndex() {
  return useQuery({
    queryKey: ["developer", "my-teams", "squads"],
    queryFn: () => api.get<MyTeamsIndex>("/my-teams/squads"),
  });
}

/** One squad's My Teams report, fetched once the squad is opened. */
export function useMyTeam(squadId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["developer", "my-teams", "squad", squadId],
    queryFn: () => api.get<MyTeam>(`/my-teams/squads/${squadId}`),
    enabled,
  });
}

export function useMyTeams() {
  return useQuery({
    queryKey: ["developer", "my-teams"],
    queryFn: () => api.get<MyTeamsResponse>("/my-teams"),
  });
}

/**
 * One project's status and action plan.
 *
 * Opening it records a visit. `since` keeps "new since your last visit" measured from the same
 * point while the page stays open, rather than each refresh clearing the marks just shown.
 */
export function useActionPlan(instanceId: string, since?: string | null) {
  return useQuery({
    queryKey: [...queryKeys.actionPlan(instanceId), since ?? null],
    queryFn: () =>
      api.get<ActionPlanResponse>(
        `${projectApi(instanceId!, "/action-plan")}${since ? `?since=${encodeURIComponent(since)}` : ""}`,
      ),
    refetchInterval: (query) => (query.state.data?.checking ? CHECKING_REFRESH_MS : false),
  });
}

/** Target dates, for Administration -> Configuration. */
export function useTargetDates() {
  return useQuery({
    queryKey: ["admin", "developer", "targets"],
    queryFn: () => api.get<{ targets: TargetDates }>("/admin/developer/targets"),
  });
}

export function useVulnStatus() {
  return useQuery({
    queryKey: queryKeys.vulnStatus,
    queryFn: () => api.get<VulnStatusResponse>("/vuln-status"),
    staleTime: 60_000,
  });
}

/** Full scanner and database state, for the admin panel. */
export function useVulnAdminStatus(options: { refetchWhileBusy?: boolean } = {}) {
  return useQuery({
    queryKey: queryKeys.vulnAdminStatus,
    queryFn: () => api.get<VulnScanStatus>("/admin/vuln/status"),
    /*
     * Polls only while something is actually happening. A sweep or a 141 MB download
     * takes minutes and an administrator watching a static page cannot tell progress
     * from a hang. Sooner while the server is reading the scanners' state again, which it
     * does behind the answer it already gave.
     */
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return false;
      if (data.scannersRefreshing) return 1_500;
      const busy = data.updates.inProgress || data.coverage.sweeping || data.coverage.pending > 0;
      return busy && options.refetchWhileBusy !== false ? 4_000 : false;
    },
  });
}

export function useVulnHistory(limit = 20) {
  return useQuery({
    queryKey: queryKeys.vulnHistory(limit),
    queryFn: () => api.get<{ attempts: VulnDbUpdateAttempt[] }>(`/admin/vuln/history?limit=${limit}`),
    select: (data) => data.attempts,
    // While a row says it is running, so the table notices when it stops.
    refetchInterval: (query) =>
      query.state.data?.attempts.some((attempt) => attempt.finishedAt === null) ? 5_000 : false,
  });
}

export function useVulnSuppressions() {
  return useQuery({
    queryKey: queryKeys.vulnSuppressions,
    queryFn: () => api.get<{ suppressions: SuppressionSummary[] }>("/admin/vuln/suppressions"),
    select: (data) => data.suppressions,
  });
}

/**
 * Estate vulnerability posture for the overview page.
 *
 * `vulnerabilities` is null when scanning is disabled - deliberately null rather than a
 * zeroed object, so a caller cannot accidentally render "0 vulnerabilities" for an estate
 * that was never assessed.
 */
export function useDashboardVulnerabilities(
  enabled: boolean,
  vulnFilter: Record<string, string> = {},
) {
  return useQuery({
    queryKey: queryKeys.dashboardVulnerabilities(vulnFilter),
    queryFn: () =>
      api.get<{ vulnerabilities: VulnerabilityReport | null }>(
        `/dashboard/vulnerabilities${toQueryString(vulnFilter)}`,
      ),
    select: (data) => data.vulnerabilities,
    // Keeps the previous figures on screen while a filter change is in flight, so the
    // block does not collapse to a spinner on every chip click.
    placeholderData: (previous) => previous,
    enabled,
  });
}

export function useAdvisorySearch(params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: queryKeys.advisorySearch(params),
    queryFn: () => api.get<Paginated<AdvisorySummary>>(`/vulnerabilities${toQueryString(params)}`),
    placeholderData: (previous) => previous,
    enabled,
  });
}

/**
 * How many scans have never had a location pass.
 *
 * Polled only while a run is in progress, so an idle admin page is not a permanent source of
 * requests - the same rule the malicious settings page follows.
 */
export function useSbomBackfillStatus() {
  return useQuery({
    queryKey: ["admin", "sbom-backfill"],
    queryFn: () => api.get<{ pending: number; running: boolean }>("/admin/scans/backfill-sbom"),
    refetchInterval: (query) => (query.state.data?.running ? 2000 : false),
  });
}

export function useAdvisoryImpact(vulnerabilityId: string | undefined) {
  return useQuery({
    queryKey: queryKeys.advisoryImpact(vulnerabilityId ?? ""),
    queryFn: () => api.get<AdvisoryImpact>(`/vulnerabilities/${encodeURIComponent(vulnerabilityId!)}`),
    enabled: Boolean(vulnerabilityId),
  });
}

export interface FindingsResponse extends Paginated<VulnerabilityFinding> {
  breakdown: VulnBreakdown;
  /** Findings per filter above the table, for each side. Absent from an older server. */
  shows?: import("@sbom/shared").PackageRowsReport["shows"];
}

export interface PackageRowsResponse {
  /** Null while the project has no build. */
  report: import("@sbom/shared").PackageRowsReport | null;
  breakdown: VulnBreakdown;
}

/** A build's findings by package. `path` is the findings address of a project or of one build. */
export function usePackageRows(path: string, params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: ["projects", "vulnerabilities", "by-package", path, params],
    queryFn: () => api.get<PackageRowsResponse>(`${path}/by-package${toQueryString(params)}`),
    enabled,
    placeholderData: (previous) => previous,
    refetchInterval: (query) => (query.state.data?.report?.checking ? CHECKING_REFRESH_MS : false),
  });
}

/** The findings of one of its rows. */
export function useRowFindings(path: string, params: Record<string, unknown>) {
  return useQuery({
    queryKey: ["projects", "vulnerabilities", "row", path, params],
    queryFn: () => api.get<Paginated<VulnerabilityFinding>>(`${path}${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

/** A build's findings one by one, from the same address. */
export function useFindingsList(path: string, params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: ["projects", "vulnerabilities", "list", path, params],
    queryFn: () => api.get<FindingsResponse>(`${path}${toQueryString(params)}`),
    enabled,
    placeholderData: (previous) => previous,
  });
}

/**
 * Fix recommendations for a project's current build, in two passes.
 *
 * The unverified pass is a single query and draws the table at once. The verified pass may
 * run the scanner over every recommended version the first time a build is opened, which can
 * take most of a minute on a large base image -- so the screen shows the first answer and
 * swaps in the second when it lands, rather than leaving a blank page for that long.
 */
export function useFixRecommendations(id: string | undefined, scope: string, enabled = true) {
  const base = useQuery({
    queryKey: queryKeys.fixRecommendations(id ?? "", { scope, verify: false }),
    queryFn: () =>
      api.get<FixRecommendationReport>(
        `${projectApi(id!, "/vulnerabilities/recommendations")}${toQueryString({ scope, verify: "false" })}`,
      ),
    enabled: Boolean(id) && enabled,
    placeholderData: (previous) => previous,
  });
  const verified = useQuery({
    queryKey: queryKeys.fixRecommendations(id ?? "", { scope, verify: true }),
    queryFn: () =>
      api.get<FixRecommendationReport>(
        `${projectApi(id!, "/vulnerabilities/recommendations")}${toQueryString({ scope, verify: "true" })}`,
      ),
    enabled: Boolean(id) && enabled,
    // Checked versions change only when the database does; re-asking on every window focus
    // would restart a scanner run for nothing.
    staleTime: 5 * 60 * 1000,
  });
  return {
    data: verified.data ?? base.data,
    verifying: verified.isFetching && !verified.data,
    verifyError: verified.error,
    isLoading: base.isLoading && !verified.data,
    error: base.error,
    refetch: () => {
      void base.refetch();
      void verified.refetch();
    },
  };
}

// --- squads -------------------------------------------------------------------

export function useSquads() {
  return useQuery({
    queryKey: queryKeys.squads,
    queryFn: () => api.get<{ squads: SquadSummary[] }>("/admin/squads"),
  });
}

export function useSquad(id: string | null) {
  return useQuery({
    queryKey: queryKeys.squad(id ?? ""),
    queryFn: () => api.get<{ squad: SquadDetail }>(`/admin/squads/${id}`),
    enabled: id !== null,
  });
}

/** Squad-wide rules: whether every squad needs a tribe. Admin only. */
export function useSquadSettings() {
  return useQuery({
    queryKey: queryKeys.squadSettings,
    queryFn: () => api.get<{ settings: SquadSettings }>("/admin/squads/settings"),
  });
}

// --- tribes -------------------------------------------------------------------

export function useTribes() {
  return useQuery({
    queryKey: queryKeys.tribes,
    queryFn: () => api.get<{ tribes: TribeSummary[] }>("/admin/tribes"),
  });
}

export function useTribe(id: string | null) {
  return useQuery({
    queryKey: queryKeys.tribe(id ?? ""),
    queryFn: () => api.get<{ tribe: TribeDetail }>(`/admin/tribes/${id}`),
    enabled: id !== null,
  });
}

/** The squads one account is on. Admin only. */
export function useUserSquads(id: string | null) {
  return useQuery({
    queryKey: queryKeys.userSquads(id ?? ""),
    queryFn: () =>
      api.get<{ squads: Array<{ id: string; name: string; isLead: boolean }> }>(`/admin/users/${id}/squads`),
    enabled: id !== null,
  });
}

export type MeResponse = { user: SessionUser };
export type { UseQueryOptions };


// --- malicious packages ------------------------------------------------------

/**
 * Feature state. Answers in every condition, including switched off.
 *
 * Kept fresh for a minute, like the vulnerability status it mirrors: the nav entry and the
 * dashboard alert both key off it, and an admin enabling detection should see the UI appear
 * without a reload.
 */
export function useMaliciousStatus() {
  return useQuery({
    queryKey: queryKeys.maliciousStatus,
    queryFn: () => api.get<MaliciousStatus>("/malicious-status"),
    staleTime: 60_000,
  });
}

/**
 * The findings list.
 *
 * `enabled` is threaded through rather than always fetching, because the endpoint answers
 * 409 while detection is off and a rejected request on every page load would fill the console
 * with errors that are not errors.
 */
export function useMaliciousFindings(params: Record<string, unknown>, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.maliciousList(params),
    queryFn: () => api.get<Paginated<MaliciousFinding>>(`/malicious${toQueryString(params)}`),
    enabled,
    placeholderData: (previous) => previous,
  });
}

/** For how many current builds with a lock file build packages are not checked yet. Null: they are not checked at all. */
export function useMaliciousBuildPackages(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.maliciousList({ of: "build-packages" }),
    queryFn: async () => (await api.get<{ buildPackages: { builds: number; notChecked: number } | null }>("/malicious/build-packages")).buildPackages,
    enabled,
  });
}

export function useMaliciousFinding(id: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.maliciousFinding(id ?? ""),
    queryFn: () => api.get<{ finding: MaliciousFindingDetail }>(`/malicious/${encodeURIComponent(id!)}`),
    select: (data) => data.finding,
    enabled: Boolean(id) && enabled,
  });
}

/**
 * The dashboard block.
 *
 * `null` is a real answer here and must survive to the renderer: it means detection is off or
 * no feed has been installed, which is a different thing from an estate with nothing wrong.
 */
export function useDashboardMalicious() {
  return useQuery({
    queryKey: queryKeys.dashboardMalicious,
    queryFn: () => api.get<{ malicious: MaliciousSummary | null }>("/dashboard/malicious"),
    select: (data) => data.malicious,
  });
}

// --- roles ------------------------------------------------------------------

/** The roles' names and descriptions, as an administrator set them. For labels everywhere. */
export function useRoleLabels() {
  return useQuery({
    queryKey: ["roleLabels"] as const,
    queryFn: () => api.get<RoleLabelsResponse>("/auth/role-labels"),
    staleTime: 5 * 60_000,
  });
}

/** The name of one role, falling back to the default while the labels load. */
export function useRoleName(): (key: RoleKey) => string {
  const labels = useRoleLabels();
  return (key) => labels.data?.roles.find((r) => r.key === key)?.name ?? DEFAULT_ROLE_LABELS[key].name;
}

export function useRolesOverview() {
  return useQuery({
    queryKey: ["admin", "roles"] as const,
    queryFn: () => api.get<RolesOverviewResponse>("/admin/roles"),
  });
}

export function useUserRoles(id: string | null) {
  return useQuery({
    queryKey: ["admin", "userRoles", id ?? ""] as const,
    queryFn: () => api.get<{ roles: UserRoles }>(`/admin/users/${id}/roles`),
    enabled: id !== null,
  });
}
