import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type {
  ChooseRepositoriesResult,
  Paginated,
  RepositoryPackageRow,
  RepositoryPackagesNotices,
  RepositoryPackagesReport,
  RepositoryPackagesSettings,
  RepositoryPackagesStatus,
} from "@sbom/shared";
import { api, toQueryString } from "./api.ts";

/** Packages of repositories no project checks. Administrators only. */

export const REPOSITORY_PACKAGES = "/admin/repositories/packages";
const KEY = ["admin", "repositories", "packages"] as const;
/** The list of repositories shows them too, and a round may have started. */
const changed = (qc: QueryClient) => void qc.invalidateQueries({ queryKey: ["admin", "repositories"] });
type At = { serverId: string; repoId: number };

export function useRepositoryPackagesStatus() {
  return useQuery({ queryKey: [...KEY, "status"], queryFn: () => api.get<RepositoryPackagesStatus>(REPOSITORY_PACKAGES), refetchInterval: 60_000 });
}

/** `at`: "server/repository", as in the address. While something is still to be read or checked it is asked for again. */
export function useRepositoryPackages(at: string) {
  return useQuery({
    queryKey: [...KEY, "report", at],
    queryFn: () => api.get<RepositoryPackagesReport>(`${REPOSITORY_PACKAGES}/${at}`),
    refetchInterval: (q) => {
      const r = q.state.data;
      return r && ((r.on && r.reading && (r.state === null || r.again)) || r.notChecked > 0 || r.buildPackages?.state === "waiting") ? 10_000 : false;
    },
  });
}

export function useRepositoryPackageList(at: string, params: { q?: string | undefined; page: number }) {
  return useQuery({
    queryKey: [...KEY, "list", at, params],
    queryFn: () => api.get<Paginated<RepositoryPackageRow>>(`${REPOSITORY_PACKAGES}/${at}/list${toQueryString({ ...params, pageSize: 50 })}`),
    placeholderData: (previous) => previous,
  });
}

/** For "Needs You". */
export function useRepositoryPackagesNotices() {
  return useQuery({ queryKey: [...KEY, "notices"], queryFn: () => api.get<RepositoryPackagesNotices>(`${REPOSITORY_PACKAGES}/notices`) });
}

export function useSaveRepositoryPackages() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: (body: RepositoryPackagesSettings) => api.put<RepositoryPackagesStatus>(`${REPOSITORY_PACKAGES}/settings`, body), onSuccess: () => changed(qc) });
}

/** The server takes 500 at a time. */
export function useChooseRepositories() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ action, items }: { action: "read" | "stop"; items: At[] | "all" }): Promise<ChooseRepositoriesResult> => {
      if (items === "all") return api.post<ChooseRepositoriesResult>(`${REPOSITORY_PACKAGES}/choose-all`, {});
      const sum: ChooseRepositoriesResult = { changed: 0, refused: [] };
      for (let i = 0; i < items.length; i += 500) {
        const one = await api.post<ChooseRepositoriesResult>(`${REPOSITORY_PACKAGES}/choose`, { action, items: items.slice(i, i + 500) });
        sum.changed += one.changed;
        sum.refused.push(...one.refused);
      }
      return sum;
    },
    onSuccess: () => changed(qc),
  });
}

export function useReadPackagesAgain(at: string) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: () => api.post<void>(`${REPOSITORY_PACKAGES}/${at}/again`, {}), onSuccess: () => changed(qc) });
}

export function useSeenMalicious(at: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { componentId: number; buildOnly: boolean; note?: string }) => api.post<void>(`${REPOSITORY_PACKAGES}/${at}/seen`, body),
    onSuccess: () => changed(qc),
  });
}
