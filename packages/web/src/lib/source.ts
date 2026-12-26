import { useEffect, useRef } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type {
  AcceptSuggestionsResult,
  BuildPackagesOverview,
  ProjectSource,
  SourceAccessTest,
  SourceAttentionRow,
  SourceChoiceInput,
  SourceNotLinkedRow,
  SourceOverview,
  SourceSettingsInput,
} from "@sbom/shared";
import { api } from "./api.ts";
import { projectApi } from "./projectPaths.ts";
import { useEnvironment } from "../environments/EnvironmentProvider.tsx";

/** Source packages: a project's lock file, read from GitLab at the build's commit. */

const ADMIN_KEY = ["admin", "repositories", "source"] as const;

/** The current build's source. Asked again while it is being read; when that ends, the project's lists are too. */
export function useProjectSource(projectId: string) {
  const qc = useQueryClient();
  const { current } = useEnvironment();
  const query = useQuery({
    queryKey: ["projects", "source", projectId, current?.id],
    queryFn: () => api.get<ProjectSource>(projectApi(projectId, "/source")),
    refetchInterval: (q) => (q.state.data?.status.state === "checking" ? 3000 : q.state.data?.buildPackages?.state === "waiting" ? 10_000 : false),
  });
  const state = query.data?.status.state;
  const before = useRef(state);
  useEffect(() => {
    if (before.current === "checking" && state && state !== "checking") void qc.invalidateQueries({ queryKey: ["projects"] });
    before.current = state;
  }, [state, qc]);
  // Build packages were checked meanwhile: the malicious ones are listed elsewhere on the page.
  const building = query.data?.buildPackages?.state;
  const builtBefore = useRef(building);
  useEffect(() => {
    if (builtBefore.current === "waiting" && building && building !== "waiting") void qc.invalidateQueries({ queryKey: ["malicious"] });
    builtBefore.current = building;
  }, [building, qc]);
  return query;
}

export function useCheckBuildPackages(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<ProjectSource>(projectApi(projectId, "/source/build-packages/check"), {}),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["projects"] }),
  });
}

export function useChooseSource(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SourceChoiceInput) => api.put<ProjectSource>(projectApi(projectId, "/source/choice"), body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["projects"] }),
  });
}

export function useCheckSource(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<ProjectSource>(projectApi(projectId, "/source/check"), {}),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["projects"] }),
  });
}

// ---- Administration > GitLab > Source Packages ----------------------------------------------------

export function useSourceOverview() {
  return useQuery({
    queryKey: [...ADMIN_KEY, "overview"],
    queryFn: () => api.get<SourceOverview>("/admin/repositories/source"),
    refetchInterval: (q) => (q.state.data?.environments.some((e) => e.states.checking > 0) ? 5000 : false),
  });
}

export function useSourceAttention() {
  return useQuery({
    queryKey: [...ADMIN_KEY, "attention"],
    queryFn: async () => (await api.get<{ builds: SourceAttentionRow[] }>("/admin/repositories/source/attention")).builds,
  });
}

export function useSourceNotLinked() {
  return useQuery({
    queryKey: [...ADMIN_KEY, "not-linked"],
    queryFn: async () => (await api.get<{ projects: SourceNotLinkedRow[] }>("/admin/repositories/source/not-linked")).projects,
  });
}

function useAdminAction<A, R>(run: (arg: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "repositories"] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });
}

export const useSaveSourceSettings = () =>
  useAdminAction((body: SourceSettingsInput) => api.put<SourceOverview>("/admin/repositories/source/settings", body));

export const useTestSourceAccess = () =>
  useMutation({ mutationFn: async () => (await api.post<{ servers: SourceAccessTest[] }>("/admin/repositories/source/test", {})).servers });

export const useRetrySource = () =>
  useAdminAction(async (_: void) => (await api.post<{ builds: number }>("/admin/repositories/source/retry", {})).builds);

const BUILD = "/admin/repositories/source/build-packages";

export function useBuildPackagesOverview() {
  return useQuery({
    queryKey: [...ADMIN_KEY, "build-packages"],
    queryFn: () => api.get<BuildPackagesOverview>(BUILD),
    refetchInterval: (q) => (q.state.data?.on && !q.state.data.blocked && q.state.data.environments.some((e) => e.states.waiting > 0) ? 5000 : false),
  });
}
export const useSaveBuildPackages = () => useAdminAction((on: boolean) => api.put<BuildPackagesOverview>(`${BUILD}/settings`, { on }));
export const useReadBuildPackagesAgain = () => useAdminAction((_: void) => api.post<{ builds: number }>(`${BUILD}/again`, {}));

/** In groups, so each request stays short: every link is one question to GitLab. */
export const useAcceptLinks = () =>
  useAdminAction(async (ids: string[]) => {
    const all: AcceptSuggestionsResult = { linked: 0, failed: [] };
    for (let i = 0; i < ids.length; i += 25) {
      const part = await api.post<AcceptSuggestionsResult>("/admin/repositories/source/accept-links", { ids: ids.slice(i, i + 25) });
      all.linked += part.linked;
      all.failed.push(...part.failed);
    }
    return all;
  });
