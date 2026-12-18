import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  REPOSITORY_SEARCH_MIN_CHARS,
  type RepositoryDiagnosis,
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
