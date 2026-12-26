import { sql } from "drizzle-orm";
import type { Database } from "../../../db/client.js";
import { setting } from "../../../db/schema.js";
import { rowsOf, type Row } from "../../../lib/rows.js";
import type { Actor, AuditService } from "../../admin/audit.service.js";

const KEY = "repositories.build_packages";

/** Whether packages used for building only are checked for malware. Off after an upgrade. */
export class BuildPackagesSettings {
  constructor(private readonly deps: { db: Database; audit: AuditService; maliciousOn: () => Promise<boolean> }) {}

  async get(): Promise<{ on: boolean; since: Date | null }> {
    const rows = await this.deps.db.execute<Row<{ value: { on?: unknown; since?: string } }>>(sql`SELECT value FROM setting WHERE key = ${KEY}`);
    const value = rowsOf(rows)[0]?.value;
    return { on: value?.on === true, since: value?.on === true && value.since ? new Date(value.since) : null };
  }

  /** Reading them only makes sense while something checks them. */
  async active(): Promise<boolean> {
    return (await this.get()).on && (await this.deps.maliciousOn());
  }

  async maliciousOn(): Promise<boolean> {
    return this.deps.maliciousOn();
  }

  async save(on: boolean, actor: Actor): Promise<void> {
    const before = await this.get();
    const value = { on, since: on ? (before.since ?? new Date()).toISOString() : null };
    await this.deps.db.insert(setting).values({ key: KEY, value }).onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
    await this.deps.audit.record({ actor, action: "build_packages.settings", targetType: "setting", targetId: KEY, metadata: { from: before.on, to: on } });
  }
}
