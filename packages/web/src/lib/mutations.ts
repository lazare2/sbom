import { useMutation, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type {
  XrayMaliciousStatus,
  IngestTokenSummary,
  RolesOverviewResponse,
  SetUserRoles,
  UpdateRoleLabels,
  OneOffScan,
  OneOffScanInput,
  SecretDecision,
  SecretFindingDetail,
  SecretScanningConfig,
  SecretRules,
  SecretRulesPreview,
  SecretRulesState,
  SecretScanningSettings,
  UserRoles,
  AcceptRisk,
  TargetDates,
  ModuleState,
  ApiTokenCreated,
  CreateApiToken,
  InProjectTerms,
  ProjectInEnvironmentDetail,
  ProjectGroupDetail,
  CreateGroupRequest,
  UpdateGroupRequest,
  AttributeDefinition,
  AttributeDefinitionInput,
  BulkSearchBody,
  BulkSearchResult,
  ConfirmProjectRequest,
  CreateProjectRequest,
  CreateIngestTokenResponse,
  ClassifySuppression,
  CreateSuppression,
  CreateEnvironmentRequest,
  CreateUserRequest,
  Environment,
  UpdateEnvironmentRequest,
  DeleteScanResponse,
  AcknowledgeMaliciousRequest,
  MaliciousAckSummary,
  MaliciousSettings,
  UpdateMaliciousSettings,
  ManualUploadResponse,
  MergeProjectRequest,
  MergeProjectResponse,
  UpdateProjectInstanceRequest,
  UpdateProjectRequest,
  ProjectRef,
  UpdateAttributeDefinitionInput,
  UpdateUserRequest,
  UpdateVulnSettings,
  UserCredentialResponse,
  SetUserProjectAccess,
  UserProjectAccess,
  UserSummary,
  VulnScannerSettings,
  UpdateFixSources,
  FixSourcesStatus,
  PackageSourceTest,
  TestPackageSource,
  UpdatePackageRepository,
  VulnProviderSettings,
  VulnScanStatus,
  OidcConnectionInput,
  OidcDiagnosis,
  OidcSettings,
  XrayConnectionInput,
  XrayDiagnosis,
  XraySettings,
  PlatformSettings,
  AttentionSettings,
  ReportRunSummary,
  MailServerSettings,
  SmtpConnection,
  SmtpDiagnosis,
  UpdatePlatformSettings,
  CreateSquad,
  CreateTribe,
  SetSquadAccess,
  SquadDetail,
  SquadSettings,
  TribeDetail,
  UpdateSquad,
  UpdateTribe,
} from "@sbom/shared";
import { api } from "./api.ts";
import { environmentApi, projectApi } from "./projectPaths.ts";
import { queryKeys } from "./queries.ts";

/**
 * Admin write hooks.
 *
 * Every one of these invalidates broadly rather than surgically patching the
 * cache. An admin write is rare and its effects are wide - a merge rewrites two
 * projects' scan history and the global package search at once - so
 * refetching is both cheaper to reason about and impossible to get subtly wrong.
 */

function invalidateProjects(qc: QueryClient): Promise<unknown> {
  return Promise.all([
    qc.invalidateQueries({ queryKey: ["projects"] }),
    // Package search rows carry project name and status, and the dashboard
    // counts projects by status. Both go stale on any project write.
    qc.invalidateQueries({ queryKey: ["components"] }),
    qc.invalidateQueries({ queryKey: ["dashboard"] }),
    qc.invalidateQueries({ queryKey: ["admin", "audit-log"] }),
    // Squad and tribe attributes are assignments: a save can change what a squad or tribe
    // holds, and the access its members have.
    qc.invalidateQueries({ queryKey: ["admin", "squads"] }),
    qc.invalidateQueries({ queryKey: ["admin", "tribes"] }),
  ]);
}

// --- manual SBOM upload -----------------------------------------------------

export interface UploadSbomVars {
  projectId: string;
  file: File;
  buildNumber?: string;
  commitSha?: string;
  branch?: string;
  imageRef?: string;
  note?: string;
  /** Re-submit an SBOM this project already holds, after a 409. */
  allowDuplicate?: boolean;
}

/**
 * Uploads an SBOM by hand for one project.
 *
 * Invalidates the whole world rather than patching the cache, and that breadth is
 * correct rather than lazy: this scan becomes the project's current build, so
 * its component list, its removed-packages view, every global package search that
 * might now hit it, the dashboard counts and the analytics report are all stale in
 * one stroke. It is exactly as wide-reaching as a CI push - the difference is only
 * that a CI push happens while nobody is looking at a cache.
 */
export function useUploadSbom() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ projectId, file, ...fields }: UploadSbomVars) => {
      const form = new FormData();
      form.append("sbom", file, file.name);
      // Empty strings are dropped rather than sent: the server treats an empty
      // multipart field as absent, but not sending it at all keeps the request
      // readable in a network log and the row unambiguous.
      if (fields.buildNumber) form.append("build_number", fields.buildNumber);
      if (fields.commitSha) form.append("commit_sha", fields.commitSha);
      if (fields.branch) form.append("branch", fields.branch);
      if (fields.imageRef) form.append("image_ref", fields.imageRef);
      if (fields.note) form.append("note", fields.note);
      if (fields.allowDuplicate) form.append("allow_duplicate", "true");

      return api.upload<InProjectTerms<ManualUploadResponse>>(projectApi(projectId, "/scans"), form);
    },
    onSuccess: (result) => {
      void invalidateProjects(qc);
      void qc.invalidateQueries({ queryKey: ["scans"] });
      void qc.invalidateQueries({ queryKey: ["analytics"] });
      void qc.invalidateQueries({ queryKey: queryKeys.project(result.projectId!) });
    },
  });
}

/**
 * Deletes one build from a project's scan history.
 *
 * Invalidates as widely as the upload it undoes, and for the same reason: if the
 * deleted scan was the project's current state, the build before it is now
 * current, so the component list, the removed-packages view, the findings, every
 * global package search that might have hit it, the dashboard counts and the
 * analytics report all describe an estate that no longer exists.
 *
 * The deleted scan's own keys are the one exception, and excluding them is not
 * tidiness. Invalidating them refetches them, and the page most likely to be open
 * when this runs is that scan's detail page -- so the delete would answer itself
 * with a pair of 404s and flash "scan not found" before the caller has navigated
 * away. Those entries are left to expire instead; nothing can route back to them,
 * because the detail page replaces its own history entry on the way out.
 */
export function useDeleteScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { scanId: string; projectId: string }) =>
      api.delete<DeleteScanResponse>(`/admin/scans/${vars.scanId}`),
    onSuccess: (result, vars) => {
      void invalidateProjects(qc);
      void qc.invalidateQueries({
        queryKey: ["scans"],
        predicate: (query) => !query.queryKey.includes(vars.scanId),
      });
      void qc.invalidateQueries({ queryKey: ["analytics"] });
      void qc.invalidateQueries({ queryKey: ["vulnerabilities"] });
      void qc.invalidateQueries({ queryKey: queryKeys.project(result.projectId!) });
    },
  });
}

// --- bulk package list search ----------------------------------------------

/**
 * Submits a pasted package list.
 *
 * Registers the list and returns its id, which the caller navigates to. The POST
 * response is seeded into the cache under the GET's key so the results render
 * immediately without a second round trip - the extra request would otherwise be
 * the price of making every search shareable, and it does not have to be.
 */
export function useSubmitPackageList() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BulkSearchBody) => api.post<BulkSearchResult>("/components/bulk-search", body),
    onSuccess: (result, body) => {
      const params = {
        scope: body.scope,
        view: body.view,
        includeInactive: body.includeInactive || undefined,
        page: 1,
        pageSize: 100,
      };
      // `input` is not in the POST response but is in the GET's, and the caller
      // already has it - so the seeded entry matches the GET shape exactly rather
      // than being a near-miss that forces a refetch.
      qc.setQueryData(queryKeys.bulkSearch(result.queryId, params), { ...result, input: body.input });
      void qc.invalidateQueries({ queryKey: queryKeys.bulkSearchLists });
    },
  });
}

// --- users -----------------------------------------------------------------

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateUserRequest) => api.post<UserCredentialResponse>("/admin/users", body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

export function useUpdateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateUserRequest }) =>
      api.patch<{ user: UserSummary }>(`/admin/users/${vars.id}`, vars.body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

// --- environments -----------------------------------------------------------

/**
 * Writing an estate invalidates everything, without exception.
 *
 * Creating one changes the switcher; renaming one changes what every page's header says;
 * deleting one destroys the projects, builds and figures that half the cache is
 * holding. There is no narrower invalidation that is safe, and a targeted one here would
 * be a guess about which cached answers mentioned the estate.
 */
function invalidateEnvironments(qc: QueryClient): Promise<unknown> {
  return Promise.all([
    qc.invalidateQueries({ queryKey: ["environments"] }),
    qc.invalidateQueries({ queryKey: ["admin"] }),
    qc.invalidateQueries({ queryKey: ["projects"] }),
    qc.invalidateQueries({ queryKey: ["dashboard"] }),
    qc.invalidateQueries({ queryKey: ["components"] }),
    qc.invalidateQueries({ queryKey: ["groups"] }),
  ]);
}

export function useCreateEnvironment() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateEnvironmentRequest) =>
      api.post<{ environment: Environment }>("/admin/environments", body),
    onSuccess: () => {
      void invalidateEnvironments(qc);
    },
  });
}

export function useUpdateEnvironment() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateEnvironmentRequest }) =>
      api.patch<{ environment: Environment }>(`/admin/environments/${vars.id}`, vars.body),
    onSuccess: () => {
      void invalidateEnvironments(qc);
    },
  });
}

/**
 * The typed name travels in the body of a DELETE rather than as a query parameter.
 *
 * A confirmation in the URL is written to the access log of every proxy between here and
 * the API, which turns "prove you meant it" into a string somebody can replay from a log
 * file.
 */
export function useDeleteEnvironment() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; confirmName: string }) =>
      api.deleteWithBody<void>(`/admin/environments/${vars.id}`, {
        confirmName: vars.confirmName,
      }),
    onSuccess: () => {
      void invalidateEnvironments(qc);
    },
  });
}

export function useSetUserProjectAccess() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: SetUserProjectAccess }) =>
      api.put<UserProjectAccess>(`/admin/users/${vars.id}/project-access`, vars.body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

/**
 * Everything about the vulnerability provider invalidates everything.
 *
 * Switching the database re-queues the whole estate, so every count, ranking and status on
 * the platform is about to change. A targeted invalidation here would be a guess about which
 * cached answers mentioned a vulnerability.
 */
function invalidateVulnProvider(qc: QueryClient): Promise<unknown> {
  return Promise.all([
    qc.invalidateQueries({ queryKey: ["admin"] }),
    qc.invalidateQueries({ queryKey: ["vulnerabilities"] }),
    qc.invalidateQueries({ queryKey: ["dashboard"] }),
    qc.invalidateQueries({ queryKey: ["projects"] }),
  ]);
}

export function useSetFixSources() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateFixSources) => api.put<FixSourcesStatus>("/admin/vuln/fix-sources", body),
    onSuccess: () => invalidateVulnProvider(qc),
  });
}

/** The organization's package repository. A token that is left out stays as it is stored. */
export function useSetPackageRepository() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdatePackageRepository) => api.put<FixSourcesStatus>("/admin/vuln/package-repository", body),
    onSuccess: () => invalidateVulnProvider(qc),
  });
}

export function useTestPackageSource() {
  return useMutation({ mutationFn: (body: TestPackageSource) => api.post<PackageSourceTest>("/admin/vuln/package-versions/test", body) });
}

/** Loads the vendors' CVE records: from the internet, or from a file. Goes on in the background. */
export function useLoadCveRecords() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (file: File | null) => {
      if (file === null) return api.post<FixSourcesStatus>("/admin/vuln/cve-records/load");
      const form = new FormData();
      form.append("archive", file, file.name);
      return api.upload<FixSourcesStatus>("/admin/vuln/cve-records/import", form);
    },
    onSuccess: (status) => qc.setQueryData(["admin", "fix-sources"], status),
    onError: () => qc.invalidateQueries({ queryKey: ["admin", "fix-sources"] }),
  });
}

export function useSetVulnProvider() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanners: VulnScannerSettings) =>
      api.put<VulnProviderSettings>("/admin/vuln/provider", { scanners }),
    onSuccess: () => {
      void invalidateVulnProvider(qc);
    },
  });
}

export function useSetXrayConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: XrayConnectionInput) =>
      api.put<XraySettings>("/admin/vuln/provider/xray", body),
    onSuccess: () => {
      void invalidateVulnProvider(qc);
    },
  });
}

/** How many requests go to Xray at the same time. */
export function useSetXrayParallel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (parallelRequests: number) =>
      api.put<{ xrayParallelRequests: number }>("/admin/vuln/provider/xray/parallel", { parallelRequests }),
    onSuccess: () => {
      void invalidateVulnProvider(qc);
    },
  });
}

/** Within how many hours Xray is asked about every package once. */
export function useSetXrayRound() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (roundHours: number) =>
      api.put<{ xrayRoundHours: number }>("/admin/vuln/provider/xray/round", { roundHours }),
    onSuccess: () => {
      void invalidateVulnProvider(qc);
    },
  });
}

/**
 * Tests the connection and measures coverage in one action.
 *
 * Resolves rather than rejects when the connection fails: the diagnosis is the answer, and
 * turning it into an ApiError would discard the hint and the coverage result that make it
 * worth having.
 */
export function useTestXrayConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (connection?: XrayConnectionInput) =>
      api.post<XrayDiagnosis>("/admin/vuln/provider/xray/test", connection ? { connection } : {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

/**
 * Saves the sign-on connection.
 *
 * The response is the full settings object, so it is written straight into the cache rather
 * than invalidated -- exact, and it saves a round trip on a screen somebody is mid-setup on.
 */
/**
 * Takes a request off the queue.
 *
 * Both actions share one hook because they differ only in the path and in nothing a caller
 * cares about: each settles one row and each invalidates the same queue. `userId` records the
 * account that was created, which is what makes "who did we let in off the back of this" an
 * answerable question later.
 */
/**
 * Mints a personal API token.
 *
 * The secret comes back exactly once and is never written into the query cache - it is
 * returned to the caller, which shows it and then forgets it. Caching it would leave a
 * credential in memory for as long as the tab stayed open, and in any devtools snapshot of it.
 */
export function useCreateApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateApiToken) => api.post<ApiTokenCreated>("/auth/api-tokens", body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["auth", "api-tokens"] });
      void qc.invalidateQueries({ queryKey: ["auth", "api-access"] });
      void qc.invalidateQueries({ queryKey: ["admin", "api-tokens"] });
    },
  });
}

/** Renames one of the caller's own tokens; the secret stays the same. */
export function useRenameApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, name }: { id: string; name: string }) => api.patch<unknown>(`/auth/api-tokens/${id}`, { name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["auth", "api-tokens"] });
      void qc.invalidateQueries({ queryKey: ["admin", "api-tokens"] });
    },
  });
}

/** Revokes one of the caller's own tokens. */
export function useRevokeApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/auth/api-tokens/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["auth", "api-tokens"] });
      void qc.invalidateQueries({ queryKey: ["auth", "api-access"] });
      void qc.invalidateQueries({ queryKey: ["admin", "api-tokens"] });
    },
  });
}

/**
 * Deletes one of the caller's own tokens outright, which frees its name for reuse.
 *
 * A separate hook from revoking rather than a flag on it, so a call site reads as the
 * decision it is: revoking keeps a record, deleting does not.
 */
export function useDeleteApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/auth/api-tokens/${id}?permanent=true`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["auth", "api-tokens"] });
      void qc.invalidateQueries({ queryKey: ["auth", "api-access"] });
      void qc.invalidateQueries({ queryKey: ["admin", "api-tokens"] });
    },
  });
}

/** Revokes anybody's token. Admin only. */
export function useRevokeAnyApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/api-tokens/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "api-tokens"] });
      void qc.invalidateQueries({ queryKey: ["auth", "api-tokens"] });
    },
  });
}

export function useSettleAccessRequest() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      action,
      userId,
    }: {
      id: string;
      action: "resolve" | "dismiss";
      userId?: string;
    }) =>
      api.post<void>(
        `/admin/access-requests/${id}/${action}`,
        action === "resolve" && userId ? { userId } : {},
      ),
    onSuccess: () => {
      // Every status, not just pending: a resolved row leaves the pending list and joins
      // another, and a stale "resolved" tab is the one place an administrator would look to
      // confirm they had not imagined pressing the button.
      void qc.invalidateQueries({ queryKey: ["admin", "access-requests"] });
    },
  });
}

export function useSetOidcConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: OidcConnectionInput) => api.put<OidcSettings>("/admin/auth/oidc", body),
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.oidcSettings(), result);
    },
  });
}

/**
 * Tests the connection.
 *
 * Resolves rather than rejects when the connection fails: the diagnosis *is* the answer, and
 * turning it into an ApiError would discard the hint and the redirect URI that make it worth
 * having. Invalidates afterwards because a test of the stored connection records its verdict.
 */
export function useTestOidcConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (connection?: OidcConnectionInput) =>
      api.post<OidcDiagnosis>("/admin/auth/oidc/test", connection ? { connection } : {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.oidcSettings() });
    },
  });
}

export function useResetUserPassword() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; password?: string }) =>
      api.post<UserCredentialResponse>(`/admin/users/${vars.id}/reset-password`, {
        ...(vars.password ? { password: vars.password } : {}),
        mustChangePassword: true,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

/**
 * Converts an account between a local password and the directory.
 *
 * Returns a credential only in one direction. Coming back from the directory the account
 * would otherwise have no way in at all, so a password is issued and has to be shown; going
 * the other way there is nothing to show, because the credential now lives at the provider.
 */
export function useSetSignInMethod() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; method: "local" | "directory" }) =>
      api.post<UserCredentialResponse>(`/admin/users/${vars.id}/sign-in-method`, {
        method: vars.method,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

export function useDeleteUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/users/${id}`),
    onSuccess: (_data, id) => {
      // Drop what was loaded about the deleted account first: refreshing it would only ask
      // the server about a user who no longer exists (404).
      qc.removeQueries({
        predicate: (q) => q.queryKey[0] === "admin" && q.queryKey.includes(id),
      });
      void qc.invalidateQueries({ queryKey: ["admin"] });
    },
  });
}

// --- projects ----------------------------------------------------------

export function useCreateProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateProjectRequest) =>
      api.post<{ project: ProjectInEnvironmentDetail }>(`/admin${environmentApi("/projects")}`, body),
    onSuccess: () => void invalidateProjects(qc),
  });
}

export function useUpdateProjectInstance() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateProjectInstanceRequest }) =>
      api.patch<{ project: ProjectInEnvironmentDetail }>(`/admin${projectApi(vars.id)}`, vars.body),
    onSuccess: () => void invalidateProjects(qc),
  });
}

/** What applies in every environment: the name, squads and tribes. */
export function useUpdateProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateProjectRequest }) =>
      api.patch<{ project: ProjectRef }>(`/admin/projects/${vars.id}`, vars.body),
    onSuccess: () => {
      void invalidateProjects(qc);
      void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });
}

export function useDeleteProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<{ scansDeleted: number }>(`/admin${projectApi(id)}`),
    onSuccess: () => void invalidateProjects(qc),
  });
}

export function useConfirmProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: ConfirmProjectRequest }) =>
      api.post<{ project: ProjectInEnvironmentDetail }>(`/admin${projectApi(vars.id, "/confirm")}`, vars.body),
    onSuccess: () => void invalidateProjects(qc),
  });
}

export function useMergeProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: MergeProjectRequest }) =>
      api.post<MergeProjectResponse>(`/admin${projectApi(vars.id, "/merge")}`, vars.body),
    // A merge moves scans between projects, so every cached scan list,
    // component page and search result may now be attributed to the wrong app.
    onSuccess: () => {
      void invalidateProjects(qc);
      void qc.invalidateQueries({ queryKey: ["scans"] });
    },
  });
}

export function useAddAlias() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; aliasName: string }) =>
      api.post<{ aliasName: string }>(`/admin${projectApi(vars.id, "/aliases")}`, {
        aliasName: vars.aliasName,
      }),
    onSuccess: () => void invalidateProjects(qc),
  });
}

export function useRemoveAlias() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; aliasName: string }) =>
      api.delete<void>(`/admin${projectApi(vars.id, "/aliases")}/${encodeURIComponent(vars.aliasName)}`),
    onSuccess: () => void invalidateProjects(qc),
  });
}

// --- attribute definitions --------------------------------------------------

function invalidateAttributes(qc: QueryClient): void {
  void qc.invalidateQueries({ queryKey: queryKeys.attributeDefinitions });
  // Definitions drive the filter dropdowns and the project list's columns.
  void qc.invalidateQueries({ queryKey: ["projects"] });
  void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
}

export function useCreateAttributeDefinition() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AttributeDefinitionInput) =>
      api.post<{ definition: AttributeDefinition }>("/admin/attribute-definitions", body),
    onSuccess: () => invalidateAttributes(qc),
  });
}

export function useUpdateAttributeDefinition() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateAttributeDefinitionInput }) =>
      api.patch<{ definition: AttributeDefinition }>(`/admin/attribute-definitions/${vars.id}`, vars.body),
    onSuccess: () => invalidateAttributes(qc),
  });
}

export function useDeleteAttributeDefinition() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; purge: boolean }) =>
      api.delete<{ valuesPurged: number }>(
        `/admin/attribute-definitions/${vars.id}${vars.purge ? "?purge=true" : ""}`,
      ),
    onSuccess: () => invalidateAttributes(qc),
  });
}

// --- ingest tokens ----------------------------------------------------------

export function useCreateIngestToken() {
  const qc = useQueryClient();
  return useMutation({
    /** `environmentId` null means a token for any environment, whose uploads must each name one. */
    mutationFn: ({
      name,
      environmentId,
      description,
    }: {
      name: string;
      environmentId: string | null;
      description?: string | null;
    }) =>
      api.post<CreateIngestTokenResponse>(
        "/admin/ingest-tokens",
        environmentId ? { name, environmentId, description } : { name, unrestricted: true, description },
      ),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.ingestTokens });
      void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
    },
  });
}

/**
 * Renames a pipeline token, or changes its description and/or environment (null: any environment). Fields left out
 * are kept. An environment change applies from the token's next upload.
 */
export function useUpdateIngestToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      ...body
    }: {
      id: string;
      name?: string;
      environmentId?: string | null;
      description?: string | null;
    }) => api.patch<{ token: IngestTokenSummary }>(`/admin/ingest-tokens/${id}`, body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.ingestTokens });
      void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
    },
  });
}

export function useRevokeIngestToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/ingest-tokens/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.ingestTokens });
      void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
    },
  });
}

/** Deletes a CI token outright, freeing its name. Scans keep the name they recorded. */
export function useDeleteIngestToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/ingest-tokens/${id}?permanent=true`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.ingestTokens });
      void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
    },
  });
}

// --- squads -----------------------------------------------------------------

/*
  Every squad write invalidates the whole admin namespace, not only the squad keys. Membership
  and grants are access: they change the Users list's Access column and any open access
  preview, and a narrower invalidation would leave those describing yesterday's reach.

  Grants, renames and deletes also rewrite projects' "squad" and "tribe" attributes, so the
  project lists are refreshed with them.
*/
function invalidateTeams(qc: ReturnType<typeof useQueryClient>): void {
  void qc.invalidateQueries({ queryKey: ["admin"] });
  void qc.invalidateQueries({ queryKey: ["projects"] });
}

export function useCreateSquad() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateSquad) => api.post<{ squad: SquadDetail }>("/admin/squads", body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useUpdateSquad() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateSquad }) =>
      api.patch<{ squad: SquadDetail }>(`/admin/squads/${vars.id}`, vars.body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useDeleteSquad() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/squads/${id}`),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useSetSquadMembers() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; userIds: string[] }) =>
      api.put<{ squad: SquadDetail }>(`/admin/squads/${vars.id}/members`, {
        userIds: vars.userIds,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin"] }),
  });
}

/** One member's "Team lead" tick box: saved at once, on its own. */
export function useSetSquadLead() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; userId: string; isLead: boolean }) =>
      api.put<{ squad: SquadDetail }>(`/admin/squads/${vars.id}/members/${vars.userId}/lead`, { isLead: vars.isLead }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin"] }),
  });
}

export function useSetSquadAccess() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: SetSquadAccess }) =>
      api.put<{ squad: SquadDetail }>(`/admin/squads/${vars.id}/access`, vars.body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useUpdateSquadSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SquadSettings) =>
      api.put<{ settings: SquadSettings }>("/admin/squads/settings", body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "squad-settings"] }),
  });
}

// --- tribes -----------------------------------------------------------------

export function useCreateTribe() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateTribe) => api.post<{ tribe: TribeDetail }>("/admin/tribes", body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useUpdateTribe() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: UpdateTribe }) =>
      api.patch<{ tribe: TribeDetail }>(`/admin/tribes/${vars.id}`, vars.body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useDeleteTribe() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/tribes/${id}`),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useSetTribeSquads() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; squadIds: string[] }) =>
      api.put<{ tribe: TribeDetail }>(`/admin/tribes/${vars.id}/squads`, { squadIds: vars.squadIds }),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useSetTribeProjects() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; projectIds: string[] }) =>
      api.put<{ tribe: TribeDetail }>(`/admin/tribes/${vars.id}/projects`, {
        projectIds: vars.projectIds,
      }),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useSetUserSquads() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; squadIds: string[] }) =>
      api.put<{ squads: Array<{ id: string; name: string }> }>(`/admin/users/${vars.id}/squads`, {
        squadIds: vars.squadIds,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin"] }),
  });
}

// --- vulnerability scanning -------------------------------------------------

/**
 * Invalidates everything vulnerability data reaches.
 *
 * Wide on purpose. Enabling scanning, installing a database or accepting a risk changes
 * the nav (a whole section appears or disappears), the overview cards, the analytics
 * report, and every per-project and per-scan view at once. Anything narrower would
 * leave part of the UI asserting the previous state.
 */
function invalidateVulnerabilities(qc: QueryClient): void {
  void qc.invalidateQueries({ queryKey: ["vuln"] });
  void qc.invalidateQueries({ queryKey: ["admin", "vuln"] });
  void qc.invalidateQueries({ queryKey: ["dashboard"] });
  void qc.invalidateQueries({ queryKey: ["analytics"] });
  void qc.invalidateQueries({ queryKey: ["projects"] });
  void qc.invalidateQueries({ queryKey: ["scans"] });
  void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
}

/**
 * Saves the platform settings.
 *
 * Invalidates broadly on purpose: the stale threshold changes which projects the list,
 * the overview and the analytics report each call stale, so a narrow invalidation would
 * leave two of the three showing the old answer.
 */
export function useUpdatePlatformSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdatePlatformSettings) =>
      api.patch<{ settings: PlatformSettings }>("/admin/settings", body),
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.platformSettings, result);
      void qc.invalidateQueries();
    },
  });
}

export function useUpdateAttentionSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AttentionSettings) =>
      api.put<{ settings: AttentionSettings }>("/admin/settings/attention", body),
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.attentionSettings, result);
      // The analytics report is decided by these, so cached reports are now wrong.
      void qc.invalidateQueries({ queryKey: ["analytics"] });
    },
  });
}

/**
 * Saves the mail server.
 *
 * A full replace rather than a patch: the form edits every field at once, and a partial
 * update would let two administrators with the page open overwrite each other's changes one
 * field at a time without either seeing a conflict.
 */
export function useUpdateReportSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: MailServerSettings) =>
      api.put<MailServerSettings>("/admin/reports/settings", body),
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.reportSettings, result);
    },
  });
}

/**
 * Send a test message through the settings currently on screen.
 *
 * `connection` is sent rather than relying on what is saved, so a relay can be tried before
 * it replaces a working configuration. Both actions resolve rather than reject when the relay
 * refuses -- the diagnosis is the answer, and turning it into an ApiError would discard the
 * hint and detail that make it worth having.
 */
export function useTestReportEmail() {
  return useMutation({
    mutationFn: (vars: { recipient: string; connection: SmtpConnection }) =>
      api.post<SmtpDiagnosis>("/admin/reports/settings/test", vars),
  });
}

/** Open the SMTP session and stop short of sending, so a failing relay costs nobody an email. */
export function useVerifySmtp() {
  return useMutation({
    mutationFn: (connection: SmtpConnection) =>
      api.post<SmtpDiagnosis>("/admin/reports/settings/verify", { connection }),
  });
}

/**
 * Generates a report now.
 *
 * Ad-hoc by default, which is what the button sends. An ad-hoc run is compared against the
 * last monthly report but never becomes the baseline for the next one, so pressing this
 * cannot shorten next month's reporting period.
 */
export function useGenerateReport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (kind: "monthly" | "adhoc") =>
      api.post<{ run: ReportRunSummary; alreadyExisted: boolean }>("/admin/reports", { kind }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.reportRuns });
    },
  });
}

export function useUpdateVulnSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateVulnSettings) => api.patch<VulnScanStatus>("/admin/vuln/settings", body),
    onSuccess: (status) => {
      // Seeded so the panel reflects the new state immediately; the invalidation behind
      // it refreshes everything else.
      qc.setQueryData(queryKeys.vulnAdminStatus, status);
      invalidateVulnerabilities(qc);
      // The menu entry follows the switch.
      void qc.invalidateQueries({ queryKey: queryKeys.modules });
    },
  });
}

/** Which severities tables show as columns, for everyone. */
export function useUpdateSeverityDisplay() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (severities: import("@sbom/shared").SeverityDisplay) =>
      api.put<{ severities: import("@sbom/shared").SeverityDisplay }>("/admin/settings/severities", { severities }),
    /*
      Every table reads the choice from the public status. Written into the cached status first,
      so the radio and the tables switch at once instead of flicking back until the refetch lands.
    */
    onSuccess: ({ severities }) => {
      qc.setQueryData<import("./queries.ts").VulnStatusResponse>(queryKeys.vulnStatus, (old) => (old ? { ...old, severities } : old));
      void qc.invalidateQueries({ queryKey: queryKeys.vulnStatus });
    },
  });
}

export interface VulnDbActionResult {
  outcome: string;
  message: string;
  status: VulnScanStatus;
}

/**
 * Runs a database update now.
 *
 * Resolves rather than rejects when there is no route to the internet: the endpoint
 * answers 200 with `outcome: "unreachable"` and the exact URL in the message, because
 * being air-gapped is a state to report and not a request that failed. The caller renders
 * the outcome; it does not need a catch.
 */
export function useUpdateVulnDb() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<VulnDbActionResult>("/admin/vuln/update"),
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.vulnAdminStatus, result.status);
      invalidateVulnerabilities(qc);
    },
  });
}

/** Installs a database from an uploaded archive - the air-gapped path. */
export function useImportVulnDb() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (file: File) => {
      const form = new FormData();
      form.append("database", file, file.name);
      return api.upload<VulnDbActionResult>("/admin/vuln/import", form);
    },
    onSuccess: (result) => {
      qc.setQueryData(queryKeys.vulnAdminStatus, result.status);
      invalidateVulnerabilities(qc);
    },
  });
}

export function useRunVulnSweep() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      api.post<{ status: string; message: string; componentsScanned: number; remaining: number }>(
        "/admin/vuln/sweep",
      ),
    onSuccess: () => invalidateVulnerabilities(qc),
  });
}

/**
 * Empty the error log.
 *
 * Offered because the log is diagnostics rather than evidence: once a problem is fixed, the
 * rows describing it are noise that hides the next one. Clearing is itself recorded in the
 * audit trail, with the number of rows discarded.
 */
export function useClearApiErrors() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.delete<{ removed: number }>("/admin/errors"),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "errors"] });
    },
  });
}

/** A team lead (or administrator) accepting a risk on one project: reason and end date required. */
export function useAcceptRisk(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AcceptRisk) =>
      api.post<{ id: string }>(`/projects/${encodeURIComponent(projectId)}/accepted-risks`, body),
    onSuccess: () => {
      invalidateVulnerabilities(qc);
      void qc.invalidateQueries({ queryKey: ["developer"] });
    },
  });
}

/** Accepting everything a row of the table by package covers: all of it, or none. */
export function useAcceptRisks(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: import("@sbom/shared").AcceptRisks) =>
      api.post<{ accepted: number }>(`/projects/${encodeURIComponent(projectId)}/accepted-risks/batch`, body),
    onSuccess: () => {
      invalidateVulnerabilities(qc);
      void qc.invalidateQueries({ queryKey: ["developer"] });
    },
  });
}

/** Changes the target dates. Every action plan and status follows at once. */
export function useUpdateTargetDates() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: TargetDates) => api.put<{ targets: TargetDates }>("/admin/developer/targets", body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin"] });
      void qc.invalidateQueries({ queryKey: ["developer"] });
    },
  });
}

export function useCreateSuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateSuppression) => api.post<{ id: string }>("/admin/vuln/suppressions", body),
    onSuccess: () => invalidateVulnerabilities(qc),
  });
}

/**
 * Applies a VEX status to a suppression that predates the field.
 *
 * Separate from creating one because these rows already exist: somebody is going back over
 * decisions that may not be theirs and saying what each one actually claims, so it can be
 * published to people outside the organization.
 */
export function useClassifySuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: ClassifySuppression }) =>
      api.patch<void>(`/admin/vuln/suppressions/${vars.id}`, vars.body),
    onSuccess: () => invalidateVulnerabilities(qc),
  });
}

export function useDeleteSuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/vuln/suppressions/${id}`),
    onSuccess: () => invalidateVulnerabilities(qc),
  });
}

// --- own password -----------------------------------------------------------

export function useChangePassword() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { currentPassword: string; newPassword: string }) =>
      api.post<{ message: string }>("/auth/change-password", vars),
    onSuccess: () => {
      // `mustChangePassword` lives on the session user, and clearing it is what
      // unlocks the rest of the app - so this refetch is load-bearing, not
      // cosmetic.
      void qc.invalidateQueries({ queryKey: queryKeys.me });
    },
  });
}

// --- project groups -----------------------------------------------------

/**
 * Group writes invalidate projects and the dashboard as well as groups.
 *
 * Not over-cautious. A group's membership decides which projects carry which chips, what
 * the `?group=` filter returns, and - because the dashboard and analytics accept a group
 * scope - what every aggregate on those pages describes. Invalidating only `["groups"]` would
 * leave a stale scoped dashboard on screen showing figures for a membership that no longer
 * exists, which is the one failure mode this feature can produce that looks like data rather
 * than like a bug.
 */
function invalidateGroups(qc: QueryClient): Promise<unknown> {
  return Promise.all([
    qc.invalidateQueries({ queryKey: ["groups"] }),
    qc.invalidateQueries({ queryKey: ["projects"] }),
    qc.invalidateQueries({ queryKey: ["dashboard"] }),
    qc.invalidateQueries({ queryKey: ["analytics"] }),
    qc.invalidateQueries({ queryKey: ["admin", "audit-log"] }),
  ]);
}

export function useCreateGroup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateGroupRequest) =>
      api.post<{ group: ProjectGroupDetail }>("/admin/groups", body),
    onSuccess: () => invalidateGroups(qc),
  });
}

export function useUpdateGroup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: UpdateGroupRequest & { id: string }) =>
      api.patch<{ group: ProjectGroupDetail }>(`/admin/groups/${id}`, body),
    onSuccess: () => invalidateGroups(qc),
  });
}

/**
 * Replaces the whole membership, matching the endpoint.
 *
 * The caller sends the complete resulting set rather than a delta, so a retry after a dropped
 * response leaves the group in the same state instead of applying an addition twice.
 */
export function useSetGroupMembers() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, projectIds }: { id: string; projectIds: string[] }) =>
      api.put<{ group: ProjectGroupDetail }>(`/admin/groups/${id}/members`, { projectIds }),
    onSuccess: () => invalidateGroups(qc),
  });
}

export function useDeleteGroup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      api.delete<{ deleted: true; memberCount: number }>(`/admin/groups/${id}`),
    onSuccess: () => invalidateGroups(qc),
  });
}


// --- malicious packages ------------------------------------------------------

/**
 * Everything a malicious-package write invalidates.
 *
 * Broad on purpose. An acknowledgement changes the findings list, the detail page and the
 * dashboard's acknowledged count at once, and a feed refresh can change every finding on the
 * platform. These are rare admin actions, so refetching beats reasoning about which cached
 * shape moved.
 */
function invalidateMalicious(qc: QueryClient): void {
  void qc.invalidateQueries({ queryKey: ["malicious"] });
  void qc.invalidateQueries({ queryKey: ["dashboard"] });
  void qc.invalidateQueries({ queryKey: ["admin", "audit-log"] });
}

export function useAcknowledgeMalicious() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: AcknowledgeMaliciousRequest) =>
      api.post<{ acknowledgement: MaliciousAckSummary }>("/admin/malicious/acknowledgements", body),
    onSuccess: () => invalidateMalicious(qc),
  });
}

export function useRemoveMaliciousAcknowledgement() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/admin/malicious/acknowledgements/${id}`),
    onSuccess: () => invalidateMalicious(qc),
  });
}

/** Run the JFrog Xray malicious-package check now. */
export function useRunXrayMaliciousCheck() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<{ xray: XrayMaliciousStatus }>("/admin/malicious/xray-check", {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "malicious"] });
    },
  });
}

export function useUpdateMaliciousSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateMaliciousSettings) =>
      api.patch<{ settings: MaliciousSettings }>("/admin/malicious/settings", body),
    onSuccess: () => {
      invalidateMalicious(qc);
      // The nav entry and every "is this on" branch key off the status endpoint.
      void qc.invalidateQueries({ queryKey: ["admin", "malicious"] });
      void qc.invalidateQueries({ queryKey: queryKeys.modules });
    },
  });
}

/**
 * Fetch the feed now.
 *
 * Resolves with an outcome rather than throwing when the feed is unreachable -- that is a
 * normal state for an air-gapped install, and the page reports it as an outcome rather than
 * as a failed request.
 */
/**
 * Re-parse stored SBOMs to recover component locations for scans ingested before the platform
 * recorded them.
 *
 * Invalidates every view that shows a path, because a successful run changes what those
 * screens can say - not merely the admin panel that triggered it. Scan and project
 * component lists, findings and malicious impacts all read the same columns.
 */
export function useBackfillSbom() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (limit?: number) =>
      api.post<{
        processed: number;
        locationsUpdated: number;
        dependantsUpdated: number;
        unreadable: number;
        remaining: number;
      }>("/admin/scans/backfill-sbom", limit === undefined ? {} : { limit }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "sbom-backfill"] });
      void qc.invalidateQueries({ queryKey: ["scans"] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["vuln"] });
      invalidateMalicious(qc);
    },
  });
}

export function useUpdateMaliciousFeed() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      api.post<{ outcome: string; message: string | null }>("/admin/malicious/update", {}),
    onSuccess: () => {
      invalidateMalicious(qc);
      void qc.invalidateQueries({ queryKey: ["admin", "malicious"] });
    },
  });
}

/**
 * Switches a module on or off on Administration -> Modules.
 *
 * Everything is refetched afterwards: a module going on or off changes the menu, the pages that
 * show its data and the dashboard panels that summarise it, and it is too rare an action to be
 * worth tracking which of those it touched.
 */
export function useSetModuleEnabled() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      api.patch<{ module: ModuleState }>(`/admin/modules/${encodeURIComponent(id)}`, { enabled }),
    onSuccess: () => {
      void qc.invalidateQueries();
    },
  });
}

// --- secrets ----------------------------------------------------------------

export function useDecideSecret(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SecretDecision) => api.put<SecretFindingDetail>(`/secrets/findings/${id}/decision`, body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["secrets"] }),
  });
}

/** "Scan now": one repository, or every repository of a project. */
export function useScanSecrets() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (target: { repositoryId: string } | { projectId: string }) =>
      api.post<{ queued: number }>(
        "repositoryId" in target ? `/secrets/repositories/${target.repositoryId}/scan` : `/secrets/projects/${target.projectId}/scan`,
        {},
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["secrets"] }),
  });
}

export function useRequestOneOffScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: OneOffScanInput) => (await api.post<{ scan: OneOffScan }>("/secrets/one-off", body)).scan,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["secrets", "one-off"] }),
  });
}

export function useDeleteOneOffScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete(`/secrets/one-off/${id}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["secrets", "one-off"] }),
  });
}

export function useSetSecretRules() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SecretRules) => api.put<SecretRulesState>("/admin/secrets/rules", body),
    onSuccess: (data) => {
      qc.setQueryData(["admin", "secrets", "rules"], data);
      void qc.invalidateQueries({ queryKey: ["secrets"] });
    },
  });
}

/** What a set of rules would hide; changes nothing. */
export function usePreviewSecretRules() {
  return useMutation({
    mutationFn: (body: SecretRules) => api.post<SecretRulesPreview>("/admin/secrets/rules/preview", body),
  });
}

export function useSetSecretScanningConfig() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SecretScanningConfig) => api.put<SecretScanningSettings>("/admin/secrets/config", body),
    onSuccess: (data) => {
      qc.setQueryData(["admin", "secrets"], data);
      void qc.invalidateQueries({ queryKey: ["secrets"] });
    },
  });
}

export function useScanAllSecrets() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<{ queued: number }>("/admin/secrets/scan-all", {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "secrets"] });
      void qc.invalidateQueries({ queryKey: ["secrets"] });
    },
  });
}

// --- roles ------------------------------------------------------------------

export function useUpdateRoleLabels() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateRoleLabels) => api.put<RolesOverviewResponse>("/admin/roles", body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "roles"] });
      void qc.invalidateQueries({ queryKey: ["roleLabels"] });
    },
  });
}

export function useSetUserRoles() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; body: SetUserRoles }) => api.put<{ roles: UserRoles }>(`/admin/users/${vars.id}/roles`, vars.body),
    onSuccess: () => invalidateTeams(qc),
  });
}

export function useSetTribeManagers() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: { id: string; userIds: string[] }) =>
      api.put<{ tribe: TribeDetail }>(`/admin/tribes/${vars.id}/managers`, { userIds: vars.userIds }),
    onSuccess: () => invalidateTeams(qc),
  });
}
