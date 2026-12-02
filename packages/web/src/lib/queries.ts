import { useQueries, useQuery, type UseQueryOptions } from "@tanstack/react-query";
import { DEFAULT_ROLE_LABELS } from "@sbom/shared";
import type {
  RoleKey,
  RoleLabelsResponse,
  RolesOverviewResponse,
  UserRoles,
  ActionPlanResponse,
  FindResults,
  PackageRecommendation,
  VersionCheck,
  MyTeamsResponse,
  TargetDates,
  MyProjectsResponse,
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
  ApplicationDetail,
  ApplicationGroupDetail,
  ApplicationGroupSummary,
  ApplicationSummary,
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
  UserApplicationAccess,
  OidcSettings,
  ApplicationAccessPreview,
  PreviewUserApplicationAccess,
  UserSummary,
  VulnBreakdown,
  VulnDbUpdateAttempt,
  VulnerabilityFinding,
  VulnerabilityReport,
  VulnProviderSettings,
  VulnScanStatus,
  CoverageReport,
  PlatformSettings,
  ReportRunSummary,
  ReportSettings,
  FixRecommendationReport,
  SquadDetail,
  SquadSettings,
  SquadSummary,
  TribeDetail,
  TribeSummary,
} from "@sbom/shared";
import type { componentSearchSort } from "@sbom/shared";
import { api, toQueryString } from "./api.ts";

/**
 * Query keys are structured as [entity, scope, params] so an invalidation can
 * target a whole entity or one exact request.
 */
export const queryKeys = {
  me: ["auth", "me"] as const,
  attributeDefinitions: ["attribute-definitions"] as const,
  applications: (params: Record<string, unknown>) => ["applications", "list", params] as const,
  groups: (params: Record<string, unknown>) => ["groups", "list", params] as const,
  group: (id: string) => ["groups", "detail", id] as const,
  groupAdvisories: (id: string, params: Record<string, unknown>) =>
    ["groups", id, "advisories", params] as const,
  application: (id: string) => ["applications", "detail", id] as const,
  applicationComponents: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "components", params] as const,
  applicationEcosystems: (id: string) => ["applications", id, "ecosystems"] as const,
  applicationScans: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "scans", params] as const,
  attributeValues: (key: string) => ["applications", "attribute-values", key] as const,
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
  applicationDiff: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "diff", params] as const,
  applicationRemoved: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "removed", params] as const,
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
  userEnvironments: (id: string) => ["admin", "user-environments", id] as const,
  userApplicationAccess: (id: string) => ["admin", "user-application-access", id] as const,
  oidcSettings: () => ["admin", "oidc-settings"] as const,
  oidcEnabled: () => ["auth", "oidc-enabled"] as const,
  accessRequests: (status: string) => ["admin", "access-requests", status] as const,
  apiAccess: ["auth", "api-access"] as const,
  apiTokens: ["auth", "api-tokens"] as const,
  allApiTokens: ["admin", "api-tokens"] as const,
  userApplicationAccessPreview: (id: string, candidate: unknown) =>
    ["admin", "user-application-access-preview", id, candidate] as const,
  environmentComparison: ["admin", "environment-comparison"] as const,
  auditLog: (params: Record<string, unknown>) => ["admin", "audit-log", params] as const,
  apiErrors: (params: Record<string, unknown>) => ["admin", "errors", params] as const,
  apiErrorSummary: ["admin", "errors", "summary"] as const,
  ingestTokens: ["admin", "ingest-tokens"] as const,
  // --- modules ---
  modules: ["modules"] as const,
  // --- developer view ---
  myProjects: ["developer", "my-projects"] as const,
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
  applicationVulnerabilities: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "vulnerabilities", params] as const,
  scanVulnerabilities: (id: string, params: Record<string, unknown>) =>
    ["scans", id, "vulnerabilities", params] as const,
  fixRecommendations: (id: string, params: Record<string, unknown>) =>
    ["applications", id, "vulnerabilities", "recommendations", params] as const,
  squads: ["admin", "squads"] as const,
  squad: (id: string) => ["admin", "squads", id] as const,
  squadSettings: ["admin", "squad-settings"] as const,
  tribes: ["admin", "tribes"] as const,
  tribe: (id: string) => ["admin", "tribes", id] as const,
  userSquads: (id: string) => ["admin", "user-squads", id] as const,
};

// --- auth ------------------------------------------------------------------

export interface ScanDetailResponse extends ScanSummary {
  applicationName: string;
  applicationStatus: string;
  specVersion: string | null;
  serialNumber: string | null;
  ingestTokenName: string | null;
  sbomSha256: string;
  /** Free-text reason recorded with a manual upload. Null for CI scans. */
  uploadNote: string | null;
  previousScanId: string | null;
  nextScanId: string | null;
}

export interface ApplicationComponentsResponse extends Paginated<ScanComponentEntry> {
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
  currentApplications: number;
  totalApplications: number;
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

export function useApplications(params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.applications(params),
    queryFn: () => api.get<Paginated<ApplicationSummary>>(`/applications${toQueryString(params)}`),
    // Keeps the previous page visible while the next one loads, so paging and
    // filtering don't flash an empty table.
    placeholderData: (previous) => previous,
  });
}

/**
 * EVERY application matching `params`, page by page, for pickers that search on the client.
 *
 * A picker that loads one page and then filters it silently hides whatever fell past that page,
 * which is how the group membership popup came to "miss" applications. 200 per request is the
 * API's maximum; the loop stops at the reported total.
 */
export function useAllApplications(params: Record<string, unknown>, enabled = true) {
  return useQuery({
    queryKey: [...queryKeys.applications(params), "all"],
    enabled,
    queryFn: async () => {
      const items: ApplicationSummary[] = [];
      for (let page = 1; page <= 500; page++) {
        const res = await api.get<Paginated<ApplicationSummary>>(
          `/applications${toQueryString({ ...params, page, pageSize: 200 })}`,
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
    queryFn: () => api.get<Paginated<ApplicationGroupSummary>>(`/groups${toQueryString(params)}`),
    placeholderData: (previous) => previous,
  });
}

export function useGroup(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.group(id ?? ""),
    queryFn: () => api.get<{ group: ApplicationGroupDetail }>(`/groups/${id}`),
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

export function useApplication(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.application(id ?? ""),
    queryFn: () => api.get<ApplicationDetail>(`/applications/${id}`),
    enabled: Boolean(id),
  });
}

export function useApplicationComponents(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.applicationComponents(id ?? "", params),
    queryFn: () =>
      api.get<ApplicationComponentsResponse>(`/applications/${id}/components${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useApplicationEcosystems(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.applicationEcosystems(id ?? ""),
    queryFn: () => api.get<{ ecosystems: EcosystemCount[] }>(`/applications/${id}/ecosystems`),
    enabled: Boolean(id),
    select: (data) => data.ecosystems,
  });
}

export function useApplicationScans(id: string | undefined, params: Record<string, unknown>) {
  return useQuery({
    queryKey: queryKeys.applicationScans(id ?? "", params),
    queryFn: () => api.get<Paginated<ScanSummary>>(`/applications/${id}/scans${toQueryString(params)}`),
    enabled: Boolean(id),
    placeholderData: (previous) => previous,
  });
}

export function useAttributeValues(key: string) {
  return useQuery({
    queryKey: queryKeys.attributeValues(key),
    queryFn: () => api.get<{ values: string[] }>(`/applications/attribute-values/${key}`),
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

/** One package in one estate: versions and every application that uses or used it. */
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
      api.get<{ scans: Array<ScanSummary & { applicationName: string }> }>(`/scans/recent?limit=${limit}`),
    select: (data) => data.scans,
  });
}

// --- diff ------------------------------------------------------------------

export interface RemovedComponentsResponse extends Paginated<RemovedComponent> {
  latestScanId: string | null;
}

export function useApplicationDiff(
  id: string | undefined,
  params: Record<string, unknown>,
  options: { enabled?: boolean } = {},
) {
  return useQuery({
    queryKey: queryKeys.applicationDiff(id ?? "", params),
    queryFn: () => api.get<ScanDiff>(`/applications/${id}/diff${toQueryString(params)}`),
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
    queryKey: queryKeys.applicationRemoved(id ?? "", params),
    queryFn: () =>
      api.get<RemovedComponentsResponse>(`/applications/${id}/removed-components${toQueryString(params)}`),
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
 * Serves both the dashboard card and the applications-list filter dropdowns, so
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
}

function bulkParams(options: BulkSearchOptions): Record<string, unknown> {
  return {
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
  const params = { scope: options.scope, includeInactive: options.includeInactive || undefined };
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

export function useAnalyticsReport(periodDays: number, filter: Record<string, unknown> = {}) {
  return useQuery({
    queryKey: queryKeys.analyticsReport(periodDays, filter),
    queryFn: () =>
      api.get<AnalyticsReport>(`/analytics/report${toQueryString({ periodDays, ...filter })}`),
    // Heavier than the dashboard's aggregates - the churn section compares two
    // builds per application - so it is cached longer. Changing the period is a
    // different key and refetches immediately.
    staleTime: 5 * 60 * 1000,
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

/**
 * URL for the PDF of a given window. Used as a plain link, so the browser downloads it.
 *
 * Carries the vulnerability filter so the printed report matches the screen it was
 * downloaded from. A Download button that quietly produced a different report than the one
 * on display is the exact drift the single-payload design exists to prevent.
 */
/** The management report as a PDF, for the same settings as the page. Used as a plain link. */
export function managementReportPdfUrl(params: Record<string, unknown>): string {
  return `/api/v1/analytics/management.pdf${toQueryString(params)}`;
}

export function analyticsReportPdfUrl(
  periodDays: number,
  filter: Record<string, unknown> = {},
): string {
  return `/api/v1/analytics/report.pdf${toQueryString({ periodDays, ...filter })}`;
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

export function useUserEnvironments(id: string | null) {
  return useQuery({
    queryKey: queryKeys.userEnvironments(id ?? ""),
    queryFn: () => api.get<{ environmentIds: string[] }>(`/admin/users/${id}/environments`),
    enabled: id !== null,
  });
}

/**
 * Whether the organisation sign-in button should be offered. Readable without a session.
 *
 * A boolean and nothing else, which is why it is safe to call from the sign-in page before
 * anybody is authenticated.
 */
export function useOidcEnabled() {
  return useQuery({
    queryKey: queryKeys.oidcEnabled(),
    queryFn: () => api.get<{ enabled: boolean }>("/auth/oidc/enabled"),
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
export function useAccessRequests(status: AccessRequestStatus = "pending") {
  return useQuery({
    queryKey: queryKeys.accessRequests(status),
    queryFn: () =>
      api.get<AccessRequestList>(`/admin/access-requests?status=${encodeURIComponent(status)}`),
    refetchInterval: 60_000,
  });
}

/** Which groups and applications one account may see. Admin only. */
export function useUserApplicationAccess(id: string | null) {
  return useQuery({
    queryKey: queryKeys.userApplicationAccess(id ?? ""),
    queryFn: () => api.get<UserApplicationAccess>(`/admin/users/${id}/application-access`),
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
export function useApplicationAccessPreview(
  id: string | null,
  candidate: PreviewUserApplicationAccess,
  enabled: boolean,
) {
  return useQuery({
    queryKey: queryKeys.userApplicationAccessPreview(id ?? "", candidate),
    queryFn: () =>
      api.post<ApplicationAccessPreview>(
        `/admin/users/${id}/application-access/preview`,
        candidate,
      ),
    enabled: id !== null && enabled,
    placeholderData: (previous) => previous,
  });
}

/**
 * The groups and applications an administrator can grant, gathered per environment.
 *
 * One request per estate rather than one for all of them, because both list endpoints are
 * scoped to a single environment by design - that scoping is the feature the rest of this
 * platform rests on, and adding a cross-estate mode to it so one admin screen could avoid a
 * few requests would be widening a boundary to save a round trip.
 *
 * Only the environments the account has actually been granted are fetched. Offering a group
 * from an estate the account cannot reach would let an administrator tick something that
 * grants nothing, since the two restrictions compose by intersection.
 *
 * ## Why the search term goes to the server
 *
 * The page size below is a cap, not a total. Filtering the fetched page in the browser
 * therefore searches the first two hundred applications per estate rather than the estate --
 * and the failure is silent and backwards: the application somebody is looking for is missing
 * precisely when there are enough applications to need a search. Passing the term through
 * means the server picks the two hundred, so a name that exists is always findable.
 */
const GRANT_PAGE_SIZE = 200;

export function useGrantableScope(environmentIds: string[], applicationSearch = "") {
  const search = applicationSearch.trim();
  const groups = useQueries({
    queries: environmentIds.map((environment) => ({
      queryKey: queryKeys.groups({ pageSize: 200, environment }),
      queryFn: () =>
        api.get<Paginated<ApplicationGroupSummary>>(
          `/groups${toQueryString({ pageSize: 200, environment })}`,
        ),
      staleTime: 60 * 1000,
    })),
  });

  const applications = useQueries({
    queries: environmentIds.map((environment) => ({
      queryKey: queryKeys.applications({
        pageSize: GRANT_PAGE_SIZE,
        environment,
        forGrant: true,
        search,
      }),
      queryFn: () =>
        api.get<Paginated<ApplicationSummary>>(
          `/applications${toQueryString({
            pageSize: GRANT_PAGE_SIZE,
            environment,
            ...(search === "" ? {} : { search }),
            // Inactive and unconfirmed applications are grantable too: a service somebody
            // needs access to is often exactly the one that has just appeared and not yet
            // been confirmed.
            status: ["active", "inactive", "pending_confirmation"],
          })}`,
        ),
      staleTime: 60 * 1000,
      // Keeps the previous page on screen while a new search term is in flight, so typing
      // does not flash an empty list between keystrokes.
      placeholderData: (previous: Paginated<ApplicationSummary> | undefined) => previous,
    })),
  });

  const all = [...groups, ...applications];
  return {
    // Each tagged with the environment it was fetched for: the lists carry no environment of their own.
    groups: groups.flatMap((q, i) => (q.data?.items ?? []).map((g) => ({ ...g, environmentId: environmentIds[i]! }))),
    applications: applications.flatMap((q, i) => (q.data?.items ?? []).map((a) => ({ ...a, environmentId: environmentIds[i]! }))),
    isLoading: all.some((q) => q.isLoading),
    /*
      Surfaced rather than swallowed. A failed request leaves both lists empty, and an empty
      list here renders as "no applications in the selected environments" -- which is a
      statement of fact about the estate, made on the strength of a request that failed. The
      administrator would then conclude there is nothing to grant.

      Found exactly that way: pageSize was over the API's cap, every request 400'd, and the
      screen calmly reported an empty estate.
    */
    error: all.find((q) => q.error)?.error ?? null,
    /** True only when the lists are known to be complete. */
    truncated: all.some((q) => (q.data?.total ?? 0) > GRANT_PAGE_SIZE),
    /** Whether a search term is narrowing the application list, which the screen says. */
    searching: search !== "",
  };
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
  coverage: { scanned: number; pending: number; sweeping: boolean; lastSweepFinishedAt: string | null } | null;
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
 * The overview shows which applications nobody is scanning; fetching the full report to
 * render one table would compute churn, fragmentation and every package ranking to throw
 * them away. Same server-side query as the report, so the two always agree.
 */
export function useCoverageGaps(limit = 8) {
  return useQuery({
    queryKey: queryKeys.coverageGaps(limit),
    queryFn: () => api.get<CoverageReport>(`/analytics/coverage?limit=${limit}`),
  });
}

/** Delivery settings for the monthly report. */
export function useReportSettings() {
  return useQuery({
    queryKey: queryKeys.reportSettings,
    queryFn: () => api.get<ReportSettings>("/admin/reports/settings"),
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

/** A package's recommended version - the one every action plan names too. */
export function usePackageRecommendation(ecosystem: string, name: string) {
  return useQuery({
    queryKey: ["packages", "recommendation", ecosystem, name],
    queryFn: () => api.get<PackageRecommendation>(`/packages/recommendation${toQueryString({ ecosystem, name })}`),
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
export function useMyTeams() {
  return useQuery({
    queryKey: ["developer", "my-teams"],
    queryFn: () => api.get<MyTeamsResponse>("/my-teams"),
  });
}

/** The signed-in person's own projects, most urgent first. */
export function useMyProjects() {
  return useQuery({
    queryKey: queryKeys.myProjects,
    queryFn: () => api.get<MyProjectsResponse>("/my-projects"),
  });
}

/**
 * One project's status and action plan.
 *
 * Opening it records a visit. `since` keeps "new since your last visit" measured from the same
 * point while the page stays open, rather than each refresh clearing the marks just shown.
 */
export function useActionPlan(applicationId: string, since?: string | null) {
  return useQuery({
    queryKey: [...queryKeys.actionPlan(applicationId), since ?? null],
    queryFn: () =>
      api.get<ActionPlanResponse>(
        `/applications/${encodeURIComponent(applicationId)}/action-plan${since ? `?since=${encodeURIComponent(since)}` : ""}`,
      ),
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
     * from a hang - but polling a settled page every few seconds would spawn a grype
     * subprocess on the server each time, since the status reads the binary and the
     * database directly.
     */
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return false;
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
}

export function useApplicationVulnerabilities(
  id: string | undefined,
  params: Record<string, unknown>,
  enabled = true,
) {
  return useQuery({
    queryKey: queryKeys.applicationVulnerabilities(id ?? "", params),
    queryFn: () => api.get<FindingsResponse>(`/applications/${id}/vulnerabilities${toQueryString(params)}`),
    enabled: Boolean(id) && enabled,
    placeholderData: (previous) => previous,
  });
}

export function useScanVulnerabilities(
  id: string | undefined,
  params: Record<string, unknown>,
  enabled = true,
) {
  return useQuery({
    queryKey: queryKeys.scanVulnerabilities(id ?? "", params),
    queryFn: () => api.get<FindingsResponse>(`/scans/${id}/vulnerabilities${toQueryString(params)}`),
    enabled: Boolean(id) && enabled,
    placeholderData: (previous) => previous,
  });
}

/**
 * Fix recommendations for an application's current build, in two passes.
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
        `/applications/${id}/vulnerabilities/recommendations${toQueryString({ scope, verify: "false" })}`,
      ),
    enabled: Boolean(id) && enabled,
    placeholderData: (previous) => previous,
  });
  const verified = useQuery({
    queryKey: queryKeys.fixRecommendations(id ?? "", { scope, verify: true }),
    queryFn: () =>
      api.get<FixRecommendationReport>(
        `/applications/${id}/vulnerabilities/recommendations${toQueryString({ scope, verify: "true" })}`,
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
