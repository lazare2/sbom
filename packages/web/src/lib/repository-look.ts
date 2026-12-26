import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import {
  REPOSITORY_SEARCH_MIN_CHARS,
  type LinkProbableResult,
  type Paginated,
  type ProjectDockerfiles,
  type RepositoryDetails,
  type RepositoryListRow,
  type RepositoryLookSettings,
  type RepositoryLookStatus,
  type RepositoryTokenNotice,
} from "@sbom/shared";
import { api, toQueryString } from "./api.ts";
import { projectApi } from "./projectPaths.ts";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";

/** Repositories nobody checks (Administration > Repositories), and the Dockerfile line of a project. */

export const LOOK = "/admin/repositories/look";
const KEY = ["admin", "repositories", "look"] as const;
const afterLook = (qc: QueryClient) => void qc.invalidateQueries({ queryKey: KEY });

/** While a round runs, the counts and the list follow it. */
const busy = (s: RepositoryLookStatus | undefined) => s?.rounds.some((r) => r.running) ?? false;

export function useLookStatus() {
  return useQuery({
    queryKey: [...KEY, "status"],
    queryFn: () => api.get<RepositoryLookStatus>(LOOK),
    refetchInterval: (q) => (busy(q.state.data) ? 5_000 : 60_000),
  });
}

export function useRepositoryList(params: Record<string, unknown>, following: boolean) {
  return useQuery({
    queryKey: [...KEY, "list", params],
    queryFn: () => api.get<Paginated<RepositoryListRow>>(`${LOOK}/list${toQueryString(params)}`),
    placeholderData: (previous) => previous,
    refetchInterval: following ? 10_000 : false,
  });
}

/** `at`: "server:repository". */
export function useRepositoryDetails(at: string) {
  const [server, repo] = at.split(":");
  return useQuery({
    queryKey: [...KEY, "details", at],
    queryFn: () => api.get<RepositoryDetails>(`${LOOK}/list/${server}/${repo}`),
    enabled: !!server && !!repo,
  });
}

export function useSaveLookSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: RepositoryLookSettings) => api.put<RepositoryLookStatus>(`${LOOK}/settings`, body),
    onSuccess: () => afterLook(qc),
  });
}

export function useLookNow() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: () => api.post<RepositoryLookStatus>(`${LOOK}/run`, {}), onSuccess: () => afterLook(qc) });
}

export function useStopLook() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: () => api.post<RepositoryLookStatus>(`${LOOK}/stop`, {}), onSuccess: () => afterLook(qc) });
}

/** GitLab groups by a part of their name; GitLab only hears from a person typing. */
export function useLookGroups(server: string | null, q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: [...KEY, "groups", server, term.toLowerCase()],
    queryFn: async () => (await api.get<{ groups: Array<{ id: number; path: string }> }>(`${LOOK}/groups?server=${server}&q=${encodeURIComponent(term)}`)).groups,
    enabled: !!server && term.length >= REPOSITORY_SEARCH_MIN_CHARS,
    staleTime: 2 * 60_000,
    refetchOnWindowFocus: false,
    retry: false,
  });
}

type Pair = { projectId: string; serverId: string; repoId: number };

export function useLinkProbable() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (items: Pair[]) => api.post<LinkProbableResult>(`${LOOK}/link`, { items }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "repositories"] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });
}

export function useNotThisProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (pair: Pair) => api.post<void>(`${LOOK}/not-this`, pair),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "repositories"] }),
  });
}

/** GitLab tokens that were refused or expire soon, for "Needs You". Asks GitLab nothing. */
export function useTokenNotices() {
  return useQuery({
    queryKey: [...KEY, "tokens"],
    queryFn: async () => (await api.get<{ tokens: RepositoryTokenNotice[] }>(`${LOOK}/tokens`)).tokens,
  });
}

export function useProjectDockerfiles(projectId: string) {
  const { current } = useEnvironment();
  return useQuery({
    queryKey: ["projects", "dockerfiles", projectId, current?.id],
    queryFn: () => api.get<ProjectDockerfiles>(projectApi(projectId, "/dockerfiles")),
  });
}
