import type { SecretGroupHit, SecretScanGroup } from "@sbom/shared";
import { gitlabGet, headerNumber, refusal, type GitlabTarget } from "../repositories/gitlab-client.js";

/** At most this many pages of 100 repositories are listed per server or group. */
export const MAX_LIST_PAGES = 500;

export interface ListedRepository {
  repo_id: number;
  path: string;
  web_url: string;
  default_branch: string | null;
}

type ProjectBody = { id: number; path_with_namespace: string; web_url: string; default_branch?: string | null };

/** Every repository a GitLab list answers, page by page; archived ones left out. */
export async function listRepositories(target: GitlabTarget, path: string, extra: Record<string, string | boolean> = {}): Promise<ListedRepository[]> {
  const found = new Map<number, ListedRepository>();
  for (let page = 1; page <= MAX_LIST_PAGES; page++) {
    const answer = await gitlabGet(target, path, { simple: true, archived: false, per_page: 100, page, order_by: "id", sort: "asc", ...extra });
    const refused = refusal(answer);
    if (refused) throw refused;
    const list = Array.isArray(answer.body) ? (answer.body as ProjectBody[]) : [];
    for (const p of list) {
      if (typeof p.id !== "number" || typeof p.path_with_namespace !== "string") continue;
      found.set(p.id, { repo_id: p.id, path: p.path_with_namespace, web_url: p.web_url, default_branch: p.default_branch ?? null });
    }
    if (!headerNumber(answer, "x-next-page") || list.length === 0) break;
  }
  return [...found.values()];
}

/** A group's own repositories and its subgroups', not the ones other groups only share with it. */
export function listGroupRepositories(target: GitlabTarget, groupId: number): Promise<ListedRepository[]> {
  return listRepositories(target, `/groups/${groupId}/projects`, { include_subgroups: true, with_shared: false });
}

/** Groups whose name or path contains `q`, as far as the token sees them. */
export async function searchGroups(target: GitlabTarget, q: string): Promise<SecretGroupHit[]> {
  const answer = await gitlabGet(target, "/groups", { search: q, per_page: 20, order_by: "path", sort: "asc" });
  const refused = refusal(answer);
  if (refused) throw refused;
  const list = Array.isArray(answer.body) ? (answer.body as { id: number; full_path: string; full_name?: string }[]) : [];
  return list.filter((g) => typeof g.id === "number" && typeof g.full_path === "string").map((g) => ({ id: g.id, path: g.full_path, name: g.full_name ?? g.full_path }));
}

/** The chosen groups of one server. */
export function groupsOf(groups: readonly SecretScanGroup[], serverId: string): SecretScanGroup[] {
  return groups.filter((g) => g.serverId === serverId);
}
