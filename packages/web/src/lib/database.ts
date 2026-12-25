import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { DatabaseConnectionInput, DatabaseMoveInput, DatabaseStatus, DatabaseTestResult } from "@sbom/shared";
import { api } from "./api.ts";

/** Administration > Database. */
const KEY = ["admin", "database"] as const;

export function useDatabaseStatus() {
  return useQuery({ queryKey: KEY, queryFn: () => api.get<DatabaseStatus>("/admin/database") });
}
/** Resolves also when a check fails: the checks are the answer. */
export function useTestDatabase() {
  return useMutation({
    mutationFn: (connection?: DatabaseConnectionInput) => api.post<DatabaseTestResult>("/admin/database/test", connection ? { connection } : {}),
  });
}
export function useChangeDatabaseConnection() {
  return useMutation({ mutationFn: (connection: DatabaseConnectionInput) => api.put<DatabaseTestResult>("/admin/database/connection", connection) });
}
export function useMoveDatabase() {
  return useMutation({ mutationFn: (body: DatabaseMoveInput) => api.post<{ stopToken: string }>("/admin/database/move", body) });
}
export function useDeletePreviousDatabase() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.delete<void>(`/admin/database/previous/${name}`),
    onSettled: () => void qc.invalidateQueries({ queryKey: KEY }),
  });
}
