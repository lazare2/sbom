import { sql } from "drizzle-orm";
import { expect, vi } from "vitest";
import type { RepositoryListRow, RepositoryPackagesReport } from "@sbom/shared";
import { look } from "../../src/modules/repositories/look/index.js";
import { commit, Lab, type Files } from "./source-lab.js";

/** A lab with repositories no project checks, for the tests of their packages. */
export const lab = new Lab();
export const AT = "/admin/repositories/packages";
let serial = 0;

export function repository(id: number, path: string, files: Files | null = {}, more: object = {}): void {
  lab.gitlab.repositories.set(id, { path, commits: new Map(files ? [[commit(5000 + ++serial), files]] : []), ...more });
}
export const push = (id: number, files: Files) => {
  const repo = lab.gitlab.repositories.get(id)!;
  repo.commits.set(commit(5000 + ++serial), files);
  repo.activity = new Date(Date.UTC(2026, 10, 2 + (serial % 27))).toISOString();
};
export const php = (packages: Record<string, string>, dev: Record<string, string> = {}, folder = ""): Files => {
  const list = (all: Record<string, string>) => Object.entries(all).map(([name, version]) => ({ name, version, dist: { type: "zip", url: `https://user:hidden@packages.example.com/${name}` } }));
  return { [`${folder}composer.json`]: '{"require":{"php":"^8.1"}}', [`${folder}composer.lock`]: JSON.stringify({ packages: list(packages), "packages-dev": list(dev) }) };
};
export const at = (id: number) => ({ serverId: lab.serverId, repoId: id });
export const choose = (...ids: number[]) => lab.call("POST", `${AT}/choose`, { action: "read", items: ids.map(at) });
export const mode = (m: "off" | "chosen" | "all") => lab.call("PUT", `${AT}/settings`, { mode: m });
export const report = (id: number): Promise<RepositoryPackagesReport> => lab.get(`${AT}/${lab.serverId}/${id}`);
export const rows = async (query = ""): Promise<Record<string, RepositoryListRow>> =>
  Object.fromEntries((await lab.get(`/admin/repositories/look/list?pageSize=200${query}`)).items.map((r: RepositoryListRow) => [r.path, r]));
export const listed = async (id: number): Promise<string[]> => (await lab.get(`${AT}/${lab.serverId}/${id}/list?pageSize=200`)).items.map((p: any) => `${p.name}@${p.version}`);
export const idle = () => look().rounds.idle();
export async function round(): Promise<void> {
  await lab.db.execute(sql`UPDATE repository_server SET listed_at = NULL`);
  await lab.call("POST", "/admin/repositories/look/run", {});
  await idle();
}
/** Everything that follows new packages: the scanners, and the malicious check. */
export async function checked(): Promise<void> {
  await idle();
  await lab.settled();
  await lab.app.ctx.sweep.sweep({ reason: "test" });
  await lab.app.ctx.maliciousMatch.sweep(new Date("2026-12-01T00:00:00Z"));
}
export const evil = (name: string, ecosystem = "npm") =>
  lab.db.execute(sql`INSERT INTO malicious_package (id, ecosystem, package_name, normalized_name, match_mode, summary)
    VALUES (${`MAL-0000-${1000 + ++serial}`}, ${ecosystem}, ${name}, ${name}, 'all_versions', 'Steals variables')`);
/** The look is on, links were looked for, and one round ran: repositories without a link have "no sign of a check". */
export async function ready(): Promise<void> {
  await lab.call("PUT", "/admin/repositories/look/settings", { mode: "all" });
  await lab.call("PUT", "/admin/repositories/check/settings", { enabled: true, intervalHours: 24, lookForSuggestions: true }).catch(() => undefined);
  await round();
  await lab.call("POST", "/admin/repositories/suggestions/scan", {});
  await vi.waitFor(async () => expect((await lab.get("/admin/repositories/look")).links.known).toBe(true), { timeout: 10_000 });
}

export const next = (): number => ++serial;
export async function open(): Promise<void> {
  await lab.open();
  noPause();
}
export function noPause(): void {
  (look().rounds as unknown as { deps: { pauseMs: number } }).deps.pauseMs = 0;
}
export async function clean(): Promise<void> {
  await idle();
  await lab.clean();
  lab.gitlab.folders = true;
}
