import { eq } from "drizzle-orm";
import { GITLEAKS_PINNED_VERSION, type GitleaksStatus, type SecretScanningSettings } from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import type { Actor, AuditService } from "../admin/audit.service.js";
import { GITLEAKS_TOOL, resolveToolBinary } from "../../services/scanner/grype-binary.js";
import { lastLine, runProcess } from "../../services/scanner/process.js";

/** The setting that switches secret scanning. Off on a fresh install and after an upgrade. */
export const SECRETS_ENABLED_KEY = "secrets.enabled";

export interface SecretScanningDeps {
  db: Database;
  config: Config;
  audit: AuditService;
}

/**
 * Secret scanning with gitleaks: the switch, and whether the program is there.
 *
 * This version carries the program and the switch only. Scanning repositories comes later; the
 * switch is stored now so an administrator's choice survives the upgrade that brings it.
 */
export class SecretScanningService {
  private versionCache: { value: GitleaksStatus; expiresAt: number } | null = null;

  constructor(private readonly deps: SecretScanningDeps) {}

  async enabled(): Promise<boolean> {
    const rows = await this.deps.db.select({ value: setting.value }).from(setting).where(eq(setting.key, SECRETS_ENABLED_KEY));
    return rows[0]?.value === true;
  }

  async setEnabled(enabled: boolean, actor: Actor | null): Promise<void> {
    const before = await this.enabled();
    if (before === enabled) return;
    await this.deps.db
      .insert(setting)
      .values({ key: SECRETS_ENABLED_KEY, value: enabled, updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value: enabled, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
    await this.deps.audit.record({
      actor,
      action: "module.switch",
      targetType: "module",
      targetId: "secrets",
      metadata: { enabled: { from: before, to: enabled } },
    });
  }

  async settings(): Promise<SecretScanningSettings> {
    return { enabled: await this.enabled(), gitleaks: await this.gitleaks() };
  }

  /** Finds gitleaks and asks it for its version. Kept a minute: the page polls nothing, but reloads. */
  async gitleaks(): Promise<GitleaksStatus> {
    if (this.versionCache && this.versionCache.expiresAt > Date.now()) return this.versionCache.value;
    const value = await this.probe();
    this.versionCache = { value, expiresAt: Date.now() + 60_000 };
    return value;
  }

  private async probe(): Promise<GitleaksStatus> {
    const resolution = await resolveToolBinary(GITLEAKS_TOOL, this.deps.config.GITLEAKS_PATH);
    const base = { pinnedVersion: GITLEAKS_PINNED_VERSION };
    if (!resolution.binary) {
      return { ...base, found: false, path: null, version: null, problem: "gitleaks is not installed on this server. It comes with the server image from 0.10.0 on." };
    }
    const result = await runProcess(resolution.binary.path, ["version"], {
      label: "gitleaks",
      timeoutMs: 15_000,
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "/tmp", NO_COLOR: "1" },
    });
    if (result.code !== 0) {
      const why = result.error?.message || lastLine(result.stderr) || `exit code ${result.code}`;
      return { ...base, found: true, path: resolution.binary.path, version: null, problem: `gitleaks is there but did not run: ${why}` };
    }
    return { ...base, found: true, path: resolution.binary.path, version: parseGitleaksVersion(result.stdout), problem: null };
  }
}

/** "v8.30.1\n" or "8.30.1" -> "8.30.1"; anything else -> null. */
export function parseGitleaksVersion(stdout: string): string | null {
  const match = /v?(\d+\.\d+\.\d+)/.exec(stdout.trim());
  return match?.[1] ?? null;
}
