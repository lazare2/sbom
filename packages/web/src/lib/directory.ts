import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type {
  ApproveDirectoryGroup,
  DirectoryConnectionInput,
  DirectoryGroupCandidate,
  DirectoryGroupDetail,
  DirectoryPersonDetail,
  DirectorySearchResult,
  DirectoryRulePreview,
  DirectoryRulePreviewInput,
  DirectoryDiagnosis,
  DirectoryDetectResponse,
  DirectoryGroup,
  DirectoryPasswordSignIn,
  DirectorySettings,
  DirectorySyncPlan,
  DirectorySyncRun,
  DirectorySyncSettings,
  DirectorySyncState,
} from "@sbom/shared";
import { api } from "./api.ts";

/** The directory (Active Directory) connection, for Administration > Directory. Admin only. */

const SETTINGS_KEY = ["admin", "directory"] as const;

/** The connection and switch, never the password. */
export function useDirectorySettings() {
  return useQuery({
    queryKey: SETTINGS_KEY,
    queryFn: async () => (await api.get<{ settings: DirectorySettings }>("/admin/directory")).settings,
  });
}

export function useSaveDirectoryConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: DirectoryConnectionInput) =>
      (await api.put<{ settings: DirectorySettings }>("/admin/directory", body)).settings,
    onSuccess: (settings) => qc.setQueryData(SETTINGS_KEY, settings),
  });
}

/** Switches signing in with the AD password on the login form. */
export function useSetPasswordSignIn() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: DirectoryPasswordSignIn) =>
      (await api.put<{ settings: DirectorySettings }>("/admin/directory/password-sign-in", body)).settings,
    onSuccess: (settings) => {
      qc.setQueryData(SETTINGS_KEY, settings);
      // The login form asks whether AD passwords are taken.
      void qc.invalidateQueries({ queryKey: ["auth"] });
    },
  });
}

/**
 * Resolves with the diagnosis even when the connection fails: the diagnosis is the answer. With a
 * connection, tests that one without saving it; with none, the saved one.
 */
export function useTestDirectoryConnection() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (connection?: DirectoryConnectionInput) =>
      (await api.post<{ diagnosis: DirectoryDiagnosis }>("/admin/directory/test", connection ? { connection } : {})).diagnosis,
    onSuccess: () => void qc.invalidateQueries({ queryKey: SETTINGS_KEY }),
  });
}

/**
 * Asks the server for its domain (its default naming context), to fill in the Base DN. With a
 * connection, uses what is typed (an empty password means the saved one); with none, the saved
 * connection. Resolves with a message rather than failing when the server cannot be asked.
 */
export function useDetectBaseDn() {
  return useMutation({
    mutationFn: async (connection?: DirectoryConnectionInput) =>
      api.post<DirectoryDetectResponse>("/admin/directory/detect-base-dn", connection ? { connection } : {}),
  });
}

/** Groups whose name contains `q` (two characters or more). */
export function useDirectoryGroups(q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: ["admin", "directory", "groups", term],
    queryFn: async () =>
      (await api.get<{ groups: DirectoryGroup[] }>(`/admin/directory/groups?q=${encodeURIComponent(term)}`)).groups,
    enabled: term.length >= 2,
    retry: false,
  });
}

/** Links a squad to a group, or moves its link. The squad lists change too. */
export function useLinkSquad() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ squadId, groupId }: { squadId: string; groupId: string }) =>
      api.put(`/admin/directory/squad-links/${squadId}`, { groupId }),
    onSuccess: () => void qc.invalidateQueries(),
  });
}

/** Unlinks a squad; its members stay. */
export function useUnlinkSquad() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (squadId: string) => api.delete(`/admin/directory/squad-links/${squadId}`),
    onSuccess: () => void qc.invalidateQueries(),
  });
}

const SYNC_KEY = ["admin", "directory", "sync"] as const;

/** The sync's settings and last run. Polled while a run is going on. */
export function useDirectorySync() {
  return useQuery({
    queryKey: SYNC_KEY,
    queryFn: async () => (await api.get<{ sync: DirectorySyncState }>("/admin/directory/sync")).sync,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : false),
  });
}

/** What a sync would do now; changes nothing. */
export function usePreviewSync() {
  return useMutation({
    mutationFn: async () => (await api.post<{ plan: DirectorySyncPlan }>("/admin/directory/sync/preview", {})).plan,
  });
}

/** Sync now; `approve` applies a plan that would otherwise wait. */
export function useRunSync() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (approve: boolean) => (await api.post<{ run: DirectorySyncRun }>("/admin/directory/sync", { approve })).run,
    onSuccess: () => void qc.invalidateQueries(),
  });
}

export function useSaveSyncSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (settings: DirectorySyncSettings) =>
      (await api.put<{ sync: DirectorySyncState }>("/admin/directory/sync/settings", settings)).sync,
    onSuccess: (sync) => qc.setQueryData(SYNC_KEY, sync),
  });
}

/** Tries a squad-group rule on the directory before saving it. */
export function useRulePreview() {
  return useMutation({
    mutationFn: async (rule: DirectoryRulePreviewInput) =>
      (await api.post<{ preview: DirectoryRulePreview }>("/admin/directory/rule/preview", rule)).preview,
  });
}

/** Groups the rule found that no squad is linked to; with `dismissed`, the dismissed ones. */
export function useCandidates(dismissed = false, enabled = true) {
  return useQuery({
    queryKey: ["admin", "directory", "candidates", dismissed],
    queryFn: async () =>
      (await api.get<{ candidates: DirectoryGroupCandidate[] }>(`/admin/directory/candidates?dismissed=${dismissed}`)).candidates,
    enabled,
  });
}

/** Makes a waiting group a squad, new or existing. Squads, links and the list all change. */
export function useApproveCandidate() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ groupId, body }: { groupId: string; body: ApproveDirectoryGroup }) =>
      api.post(`/admin/directory/candidates/${groupId}/approve`, body),
    onSuccess: () => void qc.invalidateQueries(),
  });
}

/** Dismisses a waiting group, or (restore) puts it back. */
export function useDismissCandidate() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ groupId, restore }: { groupId: string; restore?: boolean }) =>
      api.post(`/admin/directory/candidates/${groupId}/${restore ? "restore" : "dismiss"}`, {}),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin", "directory", "candidates"] }),
  });
}

/** People and groups in the directory whose names contain `q` (two characters or more). */
export function useDirectorySearch(q: string, peoplePage = 1, groupsPage = 1) {
  const term = q.trim();
  return useQuery({
    queryKey: ["admin", "directory", "search", term, peoplePage, groupsPage],
    queryFn: async () =>
      api.get<DirectorySearchResult>(
        `/admin/directory/search?q=${encodeURIComponent(term)}&peoplePage=${peoplePage}&groupsPage=${groupsPage}`,
      ),
    // Turning a page keeps the rows on screen until the next page arrives; a new search does not.
    placeholderData: (previous, previousQuery) => (previousQuery?.queryKey[3] === term ? previous : undefined),
    enabled: term.length >= 2,
    retry: false,
  });
}

/** One directory person: their groups, and their squads here. */
export function useDirectoryPerson(id: string | null) {
  return useQuery({
    queryKey: ["admin", "directory", "person", id],
    queryFn: async () => api.get<DirectoryPersonDetail>(`/admin/directory/people/${id}`),
    enabled: id !== null,
    retry: false,
  });
}

/** One directory group: its members, and its squad here. */
export function useDirectoryGroup(id: string | null) {
  return useQuery({
    queryKey: ["admin", "directory", "group", id],
    queryFn: async () => api.get<DirectoryGroupDetail>(`/admin/directory/groups/${id}`),
    enabled: id !== null,
    retry: false,
  });
}
