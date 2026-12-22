import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type {
  AutomaticEmail,
  AutomaticEmailList,
  EmailChoices,
  EmailHistoryPage,
  EmailPreview,
  EmailReach,
  EmailRecipientSelection,
  EmailTemplate,
  EmailTemplateBlock,
  EmailTemplateList,
  SavedEmailTemplate,
  SaveAutomaticEmail,
  SaveEmailTemplate,
  UserProfile,
} from "@sbom/shared";
import { api, toQueryString } from "./api.ts";

const BASE = "/admin/automatic-emails";
const KEY = ["automatic-emails"] as const;

export function useAutomaticEmails() {
  return useQuery({
    queryKey: [...KEY, "list"],
    queryFn: () => api.get<AutomaticEmailList>(BASE),
    // While something waits to be sent, its result is worth watching.
    refetchInterval: (q) => (q.state.data?.items.some((e) => (e.lastResult?.waiting ?? 0) > 0) ? 5000 : 60_000),
  });
}

export function useEmailChoices() {
  return useQuery({ queryKey: [...KEY, "choices"], queryFn: () => api.get<EmailChoices>(`${BASE}/choices`) });
}

export function useEmailTemplates() {
  return useQuery({ queryKey: [...KEY, "templates"], queryFn: () => api.get<EmailTemplateList>(`${BASE}/templates`) });
}

export interface HistoryFilter {
  email: string;
  environmentId: string;
  result: string;
  page: number;
}
export function useEmailHistory(f: HistoryFilter) {
  return useQuery({
    queryKey: [...KEY, "history", f],
    queryFn: () =>
      api.get<EmailHistoryPage>(
        `${BASE}/history${toQueryString({ email: f.email || undefined, environmentId: f.environmentId || undefined, result: f.result || undefined, page: f.page })}`,
      ),
    placeholderData: (previous) => previous,
    refetchInterval: (q) => (q.state.data?.items.some((m) => m.result === "queued" || m.result === "sending") ? 5000 : false),
  });
}

/** Who would receive it now. Null until a template, an environment and somebody are chosen. */
export function useEmailReach(input: { templateId: string; environmentId: string; recipients: EmailRecipientSelection } | null) {
  return useQuery({
    queryKey: [...KEY, "reach", input],
    queryFn: () => api.post<EmailReach>(`${BASE}/reach`, input),
    enabled: input !== null,
    placeholderData: (previous) => previous,
  });
}

export interface PreviewInput {
  templateId: string;
  draft?: { subject: string; blocks: EmailTemplateBlock[] };
  environmentId?: string;
  recipient?: string;
}
export function useEmailPreview(input: PreviewInput | null) {
  return useQuery({
    queryKey: [...KEY, "preview", input],
    queryFn: () => api.post<EmailPreview>(`${BASE}/preview`, input),
    enabled: input !== null,
    placeholderData: (previous) => previous,
    retry: false,
  });
}

function useWrite<V, R>(run: (vars: V) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => void qc.invalidateQueries({ queryKey: KEY }) });
}

export const useSaveAutomaticEmail = () =>
  useWrite((v: { id: string | null; body: SaveAutomaticEmail }) =>
    v.id ? api.put<AutomaticEmail>(`${BASE}/${v.id}`, v.body) : api.post<AutomaticEmail>(BASE, v.body),
  );
export const useSwitchAutomaticEmail = () =>
  useWrite((v: { id: string; enabled: boolean; includeExisting?: boolean }) =>
    api.put<AutomaticEmail>(`${BASE}/${v.id}/enabled`, {
      enabled: v.enabled,
      ...(v.includeExisting === undefined ? {} : { includeExisting: v.includeExisting }),
    }),
  );
export const useDeleteAutomaticEmail = () => useWrite((id: string) => api.delete<void>(`${BASE}/${id}`));
export const useRetryEmail = () => useWrite((id: string) => api.post<void>(`${BASE}/history/${id}/retry`));
export const useSaveTemplate = () =>
  useWrite((v: { id: string; body: SaveEmailTemplate }) => api.put<SavedEmailTemplate>(`${BASE}/templates/${v.id}`, v.body));
export const useDuplicateTemplate = () => useWrite((id: string) => api.post<EmailTemplate>(`${BASE}/templates/${id}/duplicate`));
export const useRestoreTemplate = () => useWrite((id: string) => api.post<EmailTemplate>(`${BASE}/templates/${id}/restore`));
export const useDeleteTemplate = () => useWrite((id: string) => api.delete<void>(`${BASE}/templates/${id}`));

export function useSendEmailTest() {
  return useMutation({
    mutationFn: (v: { templateId: string; environmentId: string }) => api.post<{ address: string }>(`${BASE}/test`, v),
  });
}

export function useProfile() {
  return useQuery({ queryKey: ["auth", "profile"], queryFn: () => api.get<UserProfile>("/auth/profile") });
}
export function useUpdateProfile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { dailySummary: boolean }) => api.patch<UserProfile>("/auth/profile", body),
    onSuccess: (profile) => qc.setQueryData(["auth", "profile"], profile),
  });
}
