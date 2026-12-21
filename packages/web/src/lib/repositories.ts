import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  REPOSITORY_SEARCH_MIN_CHARS,
  type ProjectRepositoryLink,
  type RepositoryCheckSettings,
  type RepositoryCheckStatus,
  type RepositoryDiagnosis,
  type RepositoryProblem,
  type ProjectWithTwoRepositories,
  type RepositoryLinkSuggestion,
  type RepositorySuggestionScan,
  type RepositorySearchResult,
  type RepositoryServer,
  type RepositoryServerInput,
  type RepositoryServerTestRequest,
  type RepositoryServerUpdate,
} from "@sbom/shared";
import { api } from "./api.ts";

/** Repository servers (GitLab), for Administration > Integrations > Repositories. Admin only. */

const SERVERS_KEY = ["admin", "repositories", "servers"] as const;

export function useRepositoryServers() {
  return useQuery({
    queryKey: SERVERS_KEY,
    queryFn: async () => (await api.get<{ servers: RepositoryServer[] }>("/admin/repositories/servers")).servers,
  });
}

export function useAddRepositoryServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: RepositoryServerInput) =>
      (await api.post<{ server: RepositoryServer }>("/admin/repositories/servers", body)).server,
    onSuccess: () => void qc.invalidateQueries({ queryKey: SERVERS_KEY }),
  });
}

export function useUpdateRepositoryServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, ...body }: RepositoryServerUpdate & { id: string }) =>
      (await api.patch<{ server: RepositoryServer }>(`/admin/repositories/servers/${id}`, body)).server,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories"] }),
  });
}

export function useRemoveRepositoryServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => api.delete<void>(`/admin/repositories/servers/${id}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories"] }),
  });
}

/** Tests a saved server (the result is kept), or the form as typed (kept nowhere). */
export function useTestRepositoryServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: RepositoryServerTestRequest) =>
      (await api.post<{ diagnosis: RepositoryDiagnosis }>("/admin/repositories/servers/test", body)).diagnosis,
    onSuccess: (_result, body) => {
      if (body.id && !body.connection) void qc.invalidateQueries({ queryKey: SERVERS_KEY });
    },
  });
}

/**
 * One page of a server's repositories whose names contain `q`. Only searched from three
 * characters; a page already seen is not asked for again for two minutes, and nothing is
 * refetched on its own (window focus, reconnecting), so GitLab only hears from a person typing.
 */
export function useRepositorySearch(server: string | null, q: string, page: number) {
  const term = q.trim();
  return useQuery({
    queryKey: ["admin", "repositories", "search", server, term.toLowerCase(), page],
    queryFn: async () =>
      api.get<RepositorySearchResult>(
        `/admin/repositories/search?server=${server}&q=${encodeURIComponent(term)}&page=${page}`,
      ),
    enabled: !!server && term.length >= REPOSITORY_SEARCH_MIN_CHARS,
    staleTime: 2 * 60_000,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
    // Turning a page keeps the rows on screen until the next page arrives; a new search does not.
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[3] === server && previousQuery?.queryKey[4] === term.toLowerCase() ? previous : undefined,
  });
}


// ---- links between projects and repositories --------------------------------------------------

/** A link changes the project's answers, the Projects list and the search's "Linked to". */
function afterLinkChange(qc: ReturnType<typeof useQueryClient>) {
  void qc.invalidateQueries({ queryKey: ["admin", "repositories"] });
  void qc.invalidateQueries({ queryKey: ["projects"] });
}

export function useProjectRepositoryLinks(projectId: string | null) {
  return useQuery({
    queryKey: ["admin", "repositories", "links", projectId],
    queryFn: async () => (await api.get<{ links: ProjectRepositoryLink[] }>(`/admin/repositories/links/${projectId}`)).links,
    enabled: !!projectId,
  });
}

export function useLinkRepository() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: { projectId: string; serverId: string; repoId: number }) =>
      (await api.post<{ link: ProjectRepositoryLink }>("/admin/repositories/links", body)).link,
    onSuccess: () => afterLinkChange(qc),
  });
}

export function useUnlinkRepository() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (linkId: string) => api.delete<void>(`/admin/repositories/links/${linkId}`),
    onSuccess: () => afterLinkChange(qc),
  });
}

/** Projects by name, platform-wide, for choosing one to link. */
export function useLinkableProjects(q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: ["admin", "repositories", "projects", term.toLowerCase()],
    queryFn: async () =>
      (await api.get<{ projects: Array<{ id: string; name: string }> }>(`/admin/repositories/projects?q=${encodeURIComponent(term)}`)).projects,
    enabled: term.length > 0,
    staleTime: 30_000,
  });
}

/** Suggestions, all or one project's, with the state of the look for them; polled while it runs. */
export function useRepositorySuggestions(projectId?: string) {
  return useQuery({
    queryKey: ["admin", "repositories", "suggestions", projectId ?? "all"],
    queryFn: async () =>
      api.get<{ suggestions: RepositoryLinkSuggestion[]; scan: RepositorySuggestionScan }>(
        `/admin/repositories/suggestions${projectId ? `?project=${projectId}` : ""}`,
      ),
    refetchInterval: (query) => (query.state.data?.scan.running ? 2000 : false),
  });
}

/** Projects whose builds named more than one repository lately. */
export function useTwoRepositoryProjects() {
  return useQuery({
    queryKey: ["admin", "repositories", "two-repositories"],
    queryFn: async () => (await api.get<{ projects: ProjectWithTwoRepositories[] }>("/admin/repositories/two-repositories")).projects,
    staleTime: 60_000,
  });
}

export function useStartSuggestionScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => (await api.post<{ scan: RepositorySuggestionScan }>("/admin/repositories/suggestions/scan", {})).scan,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories", "suggestions"] }),
  });
}

export function useAcceptSuggestion() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => (await api.post<{ link: ProjectRepositoryLink }>(`/admin/repositories/suggestions/${id}/accept`, {})).link,
    onSuccess: () => afterLinkChange(qc),
  });
}

export function useDismissSuggestion() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => api.post<void>(`/admin/repositories/suggestions/${id}/dismiss`, {}),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories", "suggestions"] }),
  });
}


// ---- the scheduled check ------------------------------------------------------------------------

/** The check's settings, last run and the links with a problem; polled while a check runs. */
export function useRepositoryCheck() {
  return useQuery({
    queryKey: ["admin", "repositories", "check"],
    queryFn: async () => api.get<RepositoryCheckStatus & { problems: RepositoryProblem[] }>("/admin/repositories/check"),
    refetchInterval: (query) => (query.state.data?.running ? 2000 : false),
  });
}

export function useSaveRepositoryCheckSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: RepositoryCheckSettings) => api.put<RepositoryCheckStatus>("/admin/repositories/check/settings", body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories", "check"] }),
  });
}

/** Starts a check now. When it ends, the links it changed show everywhere. */
export function useRunRepositoryCheck() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => api.post<RepositoryCheckStatus>("/admin/repositories/check/run", {}),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "repositories"] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });
}
