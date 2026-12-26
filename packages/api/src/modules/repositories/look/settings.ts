import { sql, type SQL } from "drizzle-orm";
import { repositoryLookSettingsSchema, type RepositoryLookSettings } from "@sbom/shared";
import type { Database } from "../../../db/client.js";
import { setting } from "../../../db/schema.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor, AuditService } from "../../admin/audit.service.js";

const KEY = "repositories.look";

/** Which repositories are looked at, and when. Off after an upgrade. */
export class LookSettings {
  constructor(private readonly deps: { db: Database; audit: AuditService }) {}

  async get(): Promise<RepositoryLookSettings> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`SELECT value FROM setting WHERE key = ${KEY}`);
    const parsed = repositoryLookSettingsSchema.safeParse(rowsOf(rows)[0]?.value ?? {});
    return parsed.success ? parsed.data : repositoryLookSettingsSchema.parse({});
  }

  private async write(value: RepositoryLookSettings): Promise<void> {
    await this.deps.db.insert(setting).values({ key: KEY, value: value as never }).onConflictDoUpdate({ target: setting.key, set: { value: value as never, updatedAt: new Date() } });
  }

  async save(input: RepositoryLookSettings, actor: Actor): Promise<void> {
    const before = await this.get();
    await this.write(input);
    const names = (s: RepositoryLookSettings) => s.groups.map((g) => g.path);
    await this.deps.audit.record({
      actor,
      action: "repository_look.settings",
      targetType: "setting",
      targetId: KEY,
      metadata: { from: { ...before, groups: names(before) }, to: { ...input, groups: names(input) } },
    });
  }

  /** A chosen group was renamed or moved in GitLab: its new path is used from now on. */
  async followGroup(serverId: string, id: number, path: string): Promise<void> {
    const now = await this.get();
    await this.write({ ...now, groups: now.groups.map((g) => (g.serverId === serverId && g.id === id ? { ...g, path } : g)) });
  }
}

/** A repository of `l` (repository_list) is linked to a project. */
export const isLinked = (l: SQL): SQL =>
  sql`EXISTS (SELECT 1 FROM project_repository pr WHERE pr.server_id = ${l}.server_id AND pr.repo_id = ${l}.repo_id)`;

/** A repository of `l` is one the settings include by themselves: everything, or its group is chosen. */
export function isChosen(settings: RepositoryLookSettings, l: SQL): SQL {
  if (settings.mode === "all") return settings.personal ? sql`true` : sql`NOT ${l}.personal`;
  if (settings.mode === "off" || settings.groups.length === 0) return sql`false`;
  const groups = settings.groups.map((g) => sql`(${l}.server_id = ${g.serverId}::uuid AND starts_with(lower(${l}.path), ${`${g.path.toLowerCase()}/`}))`);
  return sql`(${sql.join(groups, sql` OR `)})`;
}

/** Looked at: chosen, or linked to a project. While it is off: what was looked at before. */
export function isIncluded(settings: RepositoryLookSettings, l: SQL): SQL {
  if (settings.mode === "off") return sql`EXISTS (SELECT 1 FROM repository_look k0 WHERE k0.server_id = ${l}.server_id AND k0.repo_id = ${l}.repo_id)`;
  return sql`(${isChosen(settings, l)} OR ${isLinked(l)})`;
}
