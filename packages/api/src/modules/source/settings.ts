import { sql, type SQL } from "drizzle-orm";
import { sourceModes, type SourceMode } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import type { Actor, AuditService } from "../admin/audit.service.js";

const KEY = "repositories.source";

/** For which projects source packages are read: none (after an upgrade), chosen ones, or all. */
export class SourceSettings {
  constructor(private readonly deps: { db: Database; audit: AuditService }) {}

  private async read(): Promise<{ mode: SourceMode; since: string | null }> {
    const rows = await this.deps.db.execute<Row<{ value: { mode?: SourceMode; since?: string } }>>(sql`SELECT value FROM setting WHERE key = ${KEY}`);
    const value = rowsOf(rows)[0]?.value;
    return { mode: value?.mode && sourceModes.includes(value.mode) ? value.mode : "off", since: value?.since ?? null };
  }

  async mode(): Promise<SourceMode> {
    return (await this.read()).mode;
  }

  async on(): Promise<boolean> {
    return (await this.mode()) !== "off";
  }

  /** Since when it has been on. Builds from before are only read when somebody asks. */
  async since(): Promise<Date | null> {
    const { mode, since } = await this.read();
    return mode !== "off" && since ? new Date(since) : null;
  }

  /** A condition over a project id: reading is on for it, and (with `at`) already was at that time. */
  async projectsOn(projectId: SQL, at?: SQL): Promise<SQL> {
    const mode = await this.mode();
    if (mode === "off") return sql`false`;
    if (mode === "all") return sql`true`;
    return sql`EXISTS (SELECT 1 FROM source_project sp WHERE sp.project_id = ${projectId}${at ? sql` AND sp.added_at <= ${at}` : sql``})`;
  }

  async onFor(projectId: string): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ yes: boolean }>>(sql`SELECT ${await this.projectsOn(sql`${projectId}::uuid`)} AS yes`);
    return rowsOf(rows)[0]?.yes === true;
  }

  async projects(): Promise<Array<{ id: string; name: string }>> {
    return rowsOf(
      await this.deps.db.execute<Row<{ id: string; name: string }>>(sql`
        SELECT p.id, p.name FROM source_project sp JOIN project p ON p.id = sp.project_id ORDER BY lower(p.name)`),
    );
  }

  /** Switching off keeps what was stored; what was waiting is not read. */
  async save(input: { mode: SourceMode; projectIds?: string[] | undefined }, actor: Actor): Promise<void> {
    const before = await this.read();
    const had = (await this.projects()).map((p) => p.id);
    await this.deps.db.transaction(async (tx) => {
      const value = { mode: input.mode, since: input.mode === "off" ? null : before.mode === input.mode ? before.since : new Date().toISOString() };
      await tx.insert(setting).values({ key: KEY, value }).onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
      if (input.projectIds) {
        const ids = sql`${sql.param(input.projectIds)}::uuid[]`;
        await tx.execute(sql`DELETE FROM source_project WHERE NOT (project_id = ANY(${ids}))`);
        await tx.execute(sql`INSERT INTO source_project (project_id) SELECT id FROM project WHERE id = ANY(${ids}) ON CONFLICT DO NOTHING`);
      }
      const stillOn = input.mode === "all" ? sql`true` : input.mode === "off" ? sql`false` : sql`EXISTS (SELECT 1 FROM source_project sp WHERE sp.project_id = a.project_id)`;
      await tx.execute(sql`
        UPDATE scan_source src SET state = 'not_checked', reason = 'off', detail = NULL, next_attempt_at = NULL, finished_at = now()
          FROM scan s JOIN project_instance a ON a.id = s.instance_id
         WHERE s.id = src.scan_id AND src.state = 'checking' AND NOT ${stillOn}`);
    });
    const now = await this.projects();
    await this.deps.audit.record({
      actor,
      action: "source.settings",
      targetType: "setting",
      targetId: KEY,
      metadata: {
        from: before.mode,
        to: input.mode,
        ...(input.projectIds ? { projectsAdded: now.filter((p) => !had.includes(p.id)).map((p) => p.name), projectsRemoved: had.filter((id) => !now.some((p) => p.id === id)).length } : {}),
      },
    });
  }
}
