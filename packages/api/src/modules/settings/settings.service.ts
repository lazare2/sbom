import { sql, type SQL } from "drizzle-orm";
import {
  attentionSettingsSchema,
  DEFAULT_SEVERITY_DISPLAY,
  severityDisplaySchema,
  type SeverityDisplay,
  DEFAULT_TARGET_DATES,
  targetDatesSchema,
  type TargetDates,
  DEFAULT_ATTENTION_SETTINGS,
  type AttentionSettings,
  type OidcSettings,
  type OidcDiagnosis,
  type OidcConnectionInput,
  DEFAULT_REPORT_BODY,
  DEFAULT_REPORT_SUBJECT,
  REPORT_DEFAULT_TIMEZONE,
  STALE_THRESHOLD_MAX_DAYS,
  STALE_THRESHOLD_MIN_DAYS,
  VULN_DB_INTERVAL_DEFAULT_HOURS,
  XRAY_ROUND_LIMITS,
  reportSettingsFieldsSchema,
  updateReportSettingsSchema,
  updateMaliciousSettingsSchema,
  MALICIOUS_DEFAULT_FEED_URL,
  type MaliciousSettings,
  type VulnProvider,
  type FixSourceSettings,
  type VulnScannerSettings,
  DEFAULT_VULN_SCANNERS,
  type XrayConnectionInput,
  type XrayCoverage,
  type XraySettings,
  XRAY_PARALLEL_LIMITS,
  type PlatformSettings,
  type MailServerSettings,
  type ReportSettings,
  type SquadSettings,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { setting } from "../../db/schema.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { Actor } from "../admin/audit.service.js";
import { BadRequestError } from "../../lib/errors.js";
import { openSecret, sealSecret } from "../../lib/secret-box.js";
import type { StoredPackageRepository } from "../package-versions/package-versions.service.js";
import type { OidcClientConfig } from "../../services/auth/oidc-client.js";
import type { XrayCredentials } from "../../services/scanner/xray-client.js";

/**
 * Admin-editable runtime settings.
 *
 * Distinct from `config.ts`, which reads the environment once at boot and belongs to
 * whoever deploys the service. This is for the few values an administrator changes
 * from the UI while it runs.
 *
 * Deliberately narrow: every key here is typed, and none of them can influence what code
 * the server executes. Executable paths and credentials stay in the environment, where
 * changing them needs deployment access rather than an admin session.
 *
 * The report's mail settings are the one thing here that reaches the network, and they are
 * held to the same rule. The host is validated as a bare hostname so it cannot smuggle a
 * scheme or a credential pair, and there is no password field at all: a secret stored here
 * would be readable by every administrator and written to the audit log when it changed.
 */

export const SETTING_KEYS = {
  /** Master switch for vulnerability scanning. Off on a fresh install. */
  vulnEnabled: "vuln.enabled",
  /** Hours between scheduled database update checks. */
  vulnIntervalHours: "vuln.interval_hours",
  /** Days without a scan before a project counts as stale. */
  staleThresholdDays: "app.stale_threshold_days",
  /** Monthly report delivery, stored as one JSON object. */
  reportDelivery: "report.delivery",
  /** When Analytics flags a project as needing attention, stored as one JSON object. */
  attention: "analytics.attention",
  /** Which severities tables show as columns: `critical-high` (default) or `all`. */
  severityDisplay: "display.severities",
  /**
   * Target dates: days to fix a vulnerability used in real attacks, and a high one. The
   * critical value is not here - it is `criticalFixDays` in `attention`, so the two places an
   * administrator can set it cannot disagree.
   */
  targetDates: "developer.targets",
  /**
   * Malicious-package detection, stored as one JSON object.
   *
   * Its own key rather than fields on the vulnerability settings, because the two features
   * are independently switchable on purpose: an estate may want the malicious feed -- small,
   * fast, no scanner binary -- while leaving Grype off entirely, and one combined object
   * would make disabling either of them rewrite the other's configuration.
   */
  maliciousDetection: "malicious.detection",
  /**
   * Which vulnerability database is the authority, and how to reach it.
   *
   * One key rather than two, because the provider choice and the Xray connection are one
   * decision: switching to Xray with no connection configured is not a state anybody means
   * to be in, and separate keys would let a half-applied write produce exactly that.
   */
  vulnProvider: "vuln.provider",
  /**
   * The fingerprint of the scanner set the current findings came from, and when it last
   * changed. Its own key because it is written by the sweep, not by an administrator, and
   * folding it into the provider settings would invalidate their cache on every change.
   */
  vulnWatermark: "vuln.watermark",
  /** Which sources besides the scanners may name a fix. All off until an administrator switches them on. */
  fixSources: "vuln.fix_sources",
  packageRepository: "vuln.package_repository",
  /**
   * Single sign-on: the provider connection and the last verdict on it.
   *
   * Its own key rather than fields beside the password-auth settings, because the two are
   * independently switchable on purpose -- a deployment runs local accounts, or single
   * sign-on, or both at once -- and one combined object would make disabling either rewrite
   * the other's configuration.
   */
  oidc: "auth.oidc",
  /** Squad rules, stored as one JSON object: today only whether a squad needs a tribe. */
  squads: "squads.settings",
} as const;

/**
 * Where the monthly report starts before anyone configures it.
 *
 * Disabled, with no host and no recipients, so a fresh install cannot mail anything to
 * anyone. Everything else is a working default an administrator only has to change if they
 * disagree with it.
 */
export const DEFAULT_REPORT_SETTINGS: ReportSettings = {
  enabled: false,
  smtpHost: "",
  smtpPort: 25,
  smtpEncryption: "none",
  smtpFrom: "",
  recipients: [],
  timeZone: REPORT_DEFAULT_TIMEZONE,
  sendHour: 9,
  subjectTemplate: DEFAULT_REPORT_SUBJECT,
  bodyTemplate: DEFAULT_REPORT_BODY,
};

/**
 * Where malicious-package detection starts on a fresh install.
 *
 * Off, like vulnerability scanning, and for a stronger reason: enabling it downloads a
 * 40 MB archive from the public internet, which is not something a platform should do on
 * first boot without somebody asking for it. Alerts are off separately, so switching
 * detection on cannot start mailing people before recipients have been chosen.
 */
export const DEFAULT_MALICIOUS_SETTINGS: MaliciousSettings = {
  enabled: false,
  intervalHours: 6,
  feedUrl: MALICIOUS_DEFAULT_FEED_URL,
};

/** The stored shape. `tokenEnvelope` is ciphertext and never leaves this service as-is. */
interface StoredXray {
  baseUrl: string;
  username: string;
  tokenEnvelope: string | null;
  allowSelfSignedCertificate: boolean;
}

interface StoredOidc {
  issuerUrl: string;
  clientId: string;
  /** Sealed with SECRETS_KEY. Never returned by any endpoint, in any form. */
  clientSecretEnvelope: string | null;
  enabled: boolean;
  securityGroupName: string | null;
  secretExpiresOn: string | null;
  /** Create an account for a directory identity this platform has never seen. */
  provisionOnSignIn: boolean;
  /** Domains an account may be created for. Empty means any the provider vouches for. */
  allowedEmailDomains: string[];
  /** The last connection test, so the screen opens with a verdict rather than a blank. */
  lastTest: OidcDiagnosis | null;
}

/**
 * No connection, and switched off.
 *
 * `enabled` is stored rather than inferred from whether a connection exists, because the two
 * states differ and the difference is operationally useful: a connection can be configured
 * and tested before anybody is allowed to use it, and can be switched off during an incident
 * without destroying a credential that would then need re-issuing by the directory team.
 */
const DEFAULT_OIDC: StoredOidc = {
  issuerUrl: "",
  clientId: "",
  clientSecretEnvelope: null,
  enabled: false,
  securityGroupName: null,
  secretExpiresOn: null,
  /*
    On, including for a connection stored before the field existed: the account it creates
    reaches nothing until an administrator grants something, so the default exposes nothing
    and spares every new colleague a round trip just to exist. See the note in `schemas/oidc`.
  */
  provisionOnSignIn: true,
  allowedEmailDomains: [],
  lastTest: null,
};

interface StoredProviderSettings {
  /** The single-provider choice this replaced. Read only to migrate it into `scanners`. */
  provider: VulnProvider;
  /** Which scanners run. Absent in settings written before there were several. */
  scanners: VulnScannerSettings | null;
  xray: StoredXray;
  coverage: XrayCoverage | null;
  /** ISO timestamp standing in for a database build date, which Xray does not publish. */
  assessmentEpoch: string;
  /** Requests sent to Xray at the same time (graph scans and issue lookups). */
  xrayParallelRequests: number;
  /** Hours within which Xray is asked about every package once. */
  xrayRoundHours: number;
}

/** Xray is usually shared with CI: two requests at once unless an administrator allows more. */
export const XRAY_PARALLEL_DEFAULT = XRAY_PARALLEL_LIMITS.default;
export const XRAY_PARALLEL_MAX = XRAY_PARALLEL_LIMITS.max;

/**
 * Grype, and no connection.
 *
 * The default has to be the local database: a deployment that has never opened this screen,
 * or whose stored value cannot be read, must keep scanning rather than silently stop.
 */
const DEFAULT_PROVIDER_SETTINGS: StoredProviderSettings = {
  provider: "grype",
  scanners: null,
  xray: { baseUrl: "", username: "", tokenEnvelope: null, allowSelfSignedCertificate: false },
  coverage: null,
  assessmentEpoch: new Date(0).toISOString(),
  xrayParallelRequests: XRAY_PARALLEL_DEFAULT,
  xrayRoundHours: XRAY_ROUND_LIMITS.default,
};

export interface VulnSettings {
  enabled: boolean;
  intervalHours: number;
}

/**
 * Off by default, and that default lives here rather than in a migration.
 *
 * A migration-inserted row would make "never configured" and "explicitly disabled"
 * indistinguishable, and would silently re-enable the feature for anyone who deleted
 * the row expecting it to reset.
 */
export const DEFAULT_VULN_SETTINGS: VulnSettings = {
  enabled: false,
  intervalHours: VULN_DB_INTERVAL_DEFAULT_HOURS,
};

export class SettingsService {
  /**
   * Short-lived cache.
   *
   * The enabled flag is consulted on nearly every request that could render
   * vulnerability data, so reading it from Postgres each time would add a query to
   * most page loads. A few seconds of staleness is the right trade: it keeps the read
   * path cheap while still letting a second replica notice a toggle without any
   * cross-process invalidation machinery.
   */
  private cache: { value: VulnSettings; expiresAt: number } | null = null;
  private static readonly CACHE_TTL_MS = 5_000;

  /**
   * Cached separately from the vulnerability settings.
   *
   * The stale threshold is read by the projects list, the overview and the analytics
   * report -- three of the busiest queries -- so it gets the same short TTL for the same
   * reason. Separate entry rather than one combined object so a vulnerability toggle does
   * not invalidate it, and vice versa.
   */
  private platformCache: { value: PlatformSettings; expiresAt: number } | null = null;

  /**
   * Report settings, cached like the others.
   *
   * Read by the scheduler on every tick rather than by a request path, so the TTL matters
   * less here -- but a shared cache would mean a change to the send hour waited on a
   * vulnerability toggle to take effect, which is the kind of coupling that produces a bug
   * report once a month.
   */
  private reportCache: { value: ReportSettings; expiresAt: number } | null = null;
  private attentionCache: { value: AttentionSettings; expiresAt: number } | null = null;

  /**
   * Malicious-detection settings, cached like the rest.
   *
   * Read by the findings endpoints on every request that could render a finding, so it gets
   * the same short TTL as the vulnerability flag for the same reason.
   */
  private maliciousCache: { value: MaliciousSettings; expiresAt: number } | null = null;

  /**
   * Provider settings, cached like the rest.
   *
   * Read on every sweep tick and by the scanner resolver, so an uncached read would put a
   * query in front of every match. Its own entry rather than a shared one so that changing
   * the relay or a vulnerability toggle does not invalidate the credentials.
   */
  private providerCache: { value: StoredProviderSettings; expiresAt: number } | null = null;
  private oidcCache: { value: StoredOidc; expiresAt: number } | null = null;

  constructor(private readonly deps: { db: Database; config: Config }) {}

  /**
   * The stale threshold, falling back to the deployment's environment value.
   *
   * The fallback is the environment rather than a literal so that clearing the override
   * returns to whatever the deployment chose, and an operator who never opens the settings
   * page sees no change in behaviour from this feature existing.
   */
  async getPlatformSettings(): Promise<PlatformSettings> {
    if (this.platformCache && this.platformCache.expiresAt > Date.now()) {
      return this.platformCache.value;
    }

    const value: PlatformSettings = {
      staleThresholdDays: this.deps.config.STALE_APP_THRESHOLD_DAYS,
    };

    const rows = await this.deps.db.execute<Row<{ key: string; value: unknown }>>(sql`
      SELECT key, value FROM setting WHERE key = ${SETTING_KEYS.staleThresholdDays}
    `);
    for (const row of rowsOf(rows)) {
      // Re-validated on read, not only on write. A row can predate a narrowing of the
      // bounds, or be edited straight in the database, and an out-of-range interval reaches
      // SQL as an interval literal.
      if (
        typeof row.value === "number" &&
        Number.isInteger(row.value) &&
        row.value >= STALE_THRESHOLD_MIN_DAYS &&
        row.value <= STALE_THRESHOLD_MAX_DAYS
      ) {
        value.staleThresholdDays = row.value;
      }
    }

    this.platformCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  /**
   * Days as a SQL interval, for the queries that compare a scan date against it.
   *
   * Built here rather than at each call site so the three places that ask "is this stale"
   * cannot disagree. Interpolated as a literal after `Math.trunc`, which is safe because the
   * value is an integer validated on both write and read -- but the truncation is what makes
   * that guarantee local rather than an assumption about callers.
   */
  async staleInterval(): Promise<SQL> {
    const { staleThresholdDays } = await this.getPlatformSettings();
    return sql.raw(`interval '${Math.trunc(staleThresholdDays)} days'`);
  }

  async updatePlatformSettings(
    patch: { staleThresholdDays?: number | undefined },
    actor: Actor | null,
  ): Promise<{ before: PlatformSettings; after: PlatformSettings }> {
    const before = await this.getPlatformSettings();

    if (patch.staleThresholdDays !== undefined) {
      await this.deps.db
        .insert(setting)
        .values({
          key: SETTING_KEYS.staleThresholdDays,
          value: patch.staleThresholdDays,
          updatedByUserId: actor?.id ?? null,
          updatedByEmail: actor?.email ?? null,
        })
        .onConflictDoUpdate({
          target: setting.key,
          set: {
            value: patch.staleThresholdDays,
            updatedAt: new Date(),
            updatedByUserId: actor?.id ?? null,
            updatedByEmail: actor?.email ?? null,
          },
        });
    }

    this.platformCache = null;
    return { before, after: await this.getPlatformSettings() };
  }

  /**
   * When Analytics flags a project as needing attention.
   *
   * Re-validated on read, field by field, against the schema that guards the write: a row
   * can predate a change to the bounds or be edited by hand, and one bad field should fall
   * back to its default rather than discard the administrator's other choices.
   */
  /** Which severities tables show. A missing or unreadable value is the default, Critical and High. */
  async getSeverityDisplay(): Promise<SeverityDisplay> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.severityDisplay}
    `);
    const parsed = severityDisplaySchema.safeParse(rowsOf(rows)[0]?.value);
    return parsed.success ? parsed.data : DEFAULT_SEVERITY_DISPLAY;
  }

  async updateSeverityDisplay(
    value: SeverityDisplay,
    actor: Actor | null,
  ): Promise<{ before: SeverityDisplay; after: SeverityDisplay }> {
    const before = await this.getSeverityDisplay();
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.severityDisplay, value, updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
    return { before, after: value };
  }

  async getAttentionSettings(): Promise<AttentionSettings> {
    if (this.attentionCache && this.attentionCache.expiresAt > Date.now()) return this.attentionCache.value;

    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.attention}
    `);
    const stored = rowsOf(rows)[0]?.value;
    const value: AttentionSettings = { ...DEFAULT_ATTENTION_SETTINGS };
    if (stored && typeof stored === "object") {
      const shape = attentionSettingsSchema.shape;
      for (const key of Object.keys(shape) as Array<keyof AttentionSettings>) {
        const parsed = shape[key].safeParse((stored as Record<string, unknown>)[key]);
        if (parsed.success) (value as Record<string, unknown>)[key] = parsed.data;
      }
    }
    this.attentionCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  /**
   * The switch of a module that has no setting of its own (Reports and analytics, Organization).
   * Stored as `module.<id>` = { enabled }. A module nobody has switched is on: an upgraded server
   * keeps showing what it showed before.
   */
  async moduleEnabled(id: string): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${`module.${id}`}
    `);
    const value = rowsOf(rows)[0]?.value as { enabled?: unknown } | undefined;
    return value?.enabled !== false;
  }

  async setModuleEnabled(id: string, enabled: boolean, actor: Actor | null): Promise<void> {
    const value = { enabled };
    await this.deps.db
      .insert(setting)
      .values({ key: `module.${id}`, value, updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
  }

  /**
   * Target dates. Usable from the first start without anybody saving them: a missing or invalid
   * value falls back to its starting value, and critical comes from the attention setting.
   */
  async getTargetDates(): Promise<TargetDates> {
    const attention = await this.getAttentionSettings();
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.targetDates}
    `);
    const stored = (rowsOf(rows)[0]?.value ?? {}) as Record<string, unknown>;
    const pick = (key: "usedInAttacksDays" | "highDays") => {
      const parsed = targetDatesSchema.shape[key].safeParse(stored[key]);
      return parsed.success ? parsed.data : DEFAULT_TARGET_DATES[key];
    };
    return {
      usedInAttacksDays: pick("usedInAttacksDays"),
      criticalDays: attention.criticalFixDays,
      highDays: pick("highDays"),
    };
  }

  async updateTargetDates(
    next: TargetDates,
    actor: Actor | null,
  ): Promise<{ before: TargetDates; after: TargetDates }> {
    const before = await this.getTargetDates();
    const value = { usedInAttacksDays: next.usedInAttacksDays, highDays: next.highDays };
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.targetDates, value, updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
    if (next.criticalDays !== before.criticalDays) {
      const attention = await this.getAttentionSettings();
      await this.updateAttentionSettings({ ...attention, criticalFixDays: next.criticalDays }, actor);
    }
    return { before, after: await this.getTargetDates() };
  }

  async updateAttentionSettings(
    next: AttentionSettings,
    actor: Actor | null,
  ): Promise<{ before: AttentionSettings; after: AttentionSettings }> {
    const before = await this.getAttentionSettings();
    await this.deps.db
      .insert(setting)
      .values({
        key: SETTING_KEYS.attention,
        value: next,
        updatedByUserId: actor?.id ?? null,
        updatedByEmail: actor?.email ?? null,
      })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value: next, updatedAt: new Date(), updatedByUserId: actor?.id ?? null, updatedByEmail: actor?.email ?? null },
      });
    this.attentionCache = null;
    return { before, after: await this.getAttentionSettings() };
  }

  /**
   * Monthly report delivery settings.
   *
   * Re-validated on read against the same schema that guards the write. A row can predate a
   * change to the rules or be edited straight in the database, and this value decides where
   * the platform opens a network connection and who receives an email -- neither of which
   * should be reachable by writing a bad row.
   *
   * An invalid field falls back to its default rather than failing the read, because the
   * consequence of a bad host is a report that does not send, while the consequence of
   * throwing here is an admin page that cannot be opened to fix it.
   */
  async getReportSettings(): Promise<ReportSettings> {
    if (this.reportCache && this.reportCache.expiresAt > Date.now()) return this.reportCache.value;

    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.reportDelivery}
    `);

    const stored = rowsOf(rows)[0]?.value;
    let value = { ...DEFAULT_REPORT_SETTINGS };

    if (stored && typeof stored === "object") {
      const parsed = updateReportSettingsSchema.safeParse({
        ...DEFAULT_REPORT_SETTINGS,
        ...(stored as Record<string, unknown>),
      });
      if (parsed.success) {
        value = parsed.data;
      } else {
        /*
          Merged field by field rather than discarded wholesale. A single invalid field --
          a host that no longer passes a tightened rule, say -- should not throw away the
          recipient list an administrator spent time entering.
        */
        for (const [key, fieldSchema] of Object.entries(reportSettingsFieldsSchema.shape)) {
          const candidate = (stored as Record<string, unknown>)[key];
          if (candidate === undefined) continue;
          const field = fieldSchema.safeParse(candidate);
          if (field.success) (value as Record<string, unknown>)[key] = field.data;
        }
      }
    }

    this.reportCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  /** Saves the mail server and time zone. The monthly report's earlier recipients and text stay stored beside them. */
  async updateMailServer(
    mail: MailServerSettings,
    actor: Actor | null,
  ): Promise<{ before: ReportSettings; after: ReportSettings }> {
    this.reportCache = null;
    const before = await this.getReportSettings();
    const next = { ...before, ...mail };

    await this.deps.db
      .insert(setting)
      .values({
        key: SETTING_KEYS.reportDelivery,
        value: next,
        updatedByUserId: actor?.id ?? null,
        updatedByEmail: actor?.email ?? null,
      })
      .onConflictDoUpdate({
        target: setting.key,
        set: {
          value: next,
          updatedAt: new Date(),
          updatedByUserId: actor?.id ?? null,
          updatedByEmail: actor?.email ?? null,
        },
      });

    this.reportCache = null;
    return { before, after: await this.getReportSettings() };
  }

  async getVulnSettings(): Promise<VulnSettings> {
    if (this.cache && this.cache.expiresAt > Date.now()) return this.cache.value;

    const rows = await this.deps.db.execute<Row<{ key: string; value: unknown }>>(sql`
      SELECT key, value FROM setting
      WHERE key IN (${SETTING_KEYS.vulnEnabled}, ${SETTING_KEYS.vulnIntervalHours})
    `);

    const value = { ...DEFAULT_VULN_SETTINGS };
    for (const row of rowsOf(rows)) {
      if (row.key === SETTING_KEYS.vulnEnabled && typeof row.value === "boolean") {
        value.enabled = row.value;
      }
      if (
        row.key === SETTING_KEYS.vulnIntervalHours &&
        typeof row.value === "number" &&
        Number.isFinite(row.value) &&
        row.value > 0
      ) {
        value.intervalHours = row.value;
      }
    }

    this.cache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  /**
   * Convenience read used on the hot path.
   *
   * Fails closed: if the settings table cannot be read, scanning is reported as
   * disabled rather than assumed on. A database problem must not cause the platform
   * to start rendering half-populated vulnerability figures.
   */

  // -- vulnerability provider -------------------------------------------------

  /**
   * Which vulnerability database is the authority, and how to reach it.
   *
   * Stored as one object under a single key, like the report's delivery settings, because
   * the provider choice and the Xray connection are one decision: switching to Xray with no
   * connection configured is not a state anybody means to be in, and two keys would let a
   * half-applied write produce exactly that.
   *
   * The token is held encrypted and is never part of what this method returns. Callers that
   * need to *use* it go through `xrayCredentials`, which is the only path that decrypts.
   */
  private async getProviderSettings(): Promise<StoredProviderSettings> {
    if (this.providerCache && this.providerCache.expiresAt > Date.now()) {
      return this.providerCache.value;
    }

    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.vulnProvider}
    `);

    const stored = rowsOf(rows)[0]?.value;
    const value: StoredProviderSettings = { ...DEFAULT_PROVIDER_SETTINGS };
    if (stored && typeof stored === "object") {
      const raw = stored as Record<string, unknown>;
      if (raw.provider === "grype" || raw.provider === "xray") value.provider = raw.provider;
      if (raw.scanners && typeof raw.scanners === "object") {
        const s = raw.scanners as Record<string, unknown>;
        value.scanners = {
          grype: s.grype === true,
          trivy: s.trivy === true,
          osv: s.osv === true,
          xray: s.xray === true,
        };
      }
      if (raw.xray && typeof raw.xray === "object") {
        value.xray = { ...value.xray, ...(raw.xray as Record<string, unknown>) } as StoredXray;
      }
      if (raw.coverage && typeof raw.coverage === "object") {
        value.coverage = raw.coverage as XrayCoverage;
      }
      if (typeof raw.assessmentEpoch === "string") value.assessmentEpoch = raw.assessmentEpoch;
      if (typeof raw.xrayParallelRequests === "number" && Number.isInteger(raw.xrayParallelRequests)) {
        value.xrayParallelRequests = Math.min(XRAY_PARALLEL_MAX, Math.max(1, raw.xrayParallelRequests));
      }
      if (typeof raw.xrayRoundHours === "number" && Number.isInteger(raw.xrayRoundHours)) {
        value.xrayRoundHours = Math.min(XRAY_ROUND_LIMITS.max, Math.max(XRAY_ROUND_LIMITS.min, raw.xrayRoundHours));
      }
    }

    this.providerCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  /**
   * The active provider, defaulting to Grype.
   *
   * Read on every sweep and by the scanner resolver, so it is cached like the rest. The
   * fallback matters: a deployment that has never touched this setting, or one whose stored
   * value is unreadable, must keep matching against the local database rather than silently
   * stop scanning.
   */
  async vulnProvider(): Promise<VulnProvider> {
    try {
      return (await this.getProviderSettings()).provider;
    } catch {
      return "grype";
    }
  }

  /**
   * Which scanners run.
   *
   * Grype, Trivy and OSV by default. A deployment that had chosen Xray as its one provider
   * keeps Xray on beside them, so upgrading never quietly drops the database somebody chose;
   * one that had not, gets Xray off until an administrator ticks it.
   */
  async vulnScanners(): Promise<VulnScannerSettings> {
    try {
      const stored = await this.getProviderSettings();
      return stored.scanners ?? { ...DEFAULT_VULN_SCANNERS, xray: stored.provider === "xray" };
    } catch {
      return { ...DEFAULT_VULN_SCANNERS };
    }
  }

  async setVulnScanners(scanners: VulnScannerSettings): Promise<void> {
    const current = await this.getProviderSettings();
    await this.writeProviderSettings({ ...current, scanners });
  }

  /** Not cached: read again for every batch of findings that is stored. */
  async fixSources(tx?: Pick<Database, "execute">): Promise<FixSourceSettings> {
    const rows = await (tx ?? this.deps.db).execute<Row<{ value: unknown }>>(sql`SELECT value FROM setting WHERE key = ${SETTING_KEYS.fixSources} ${tx ? sql`FOR UPDATE` : sql``}`);
    const value = rowsOf(rows)[0]?.value as Partial<FixSourceSettings> | undefined;
    return {
      otherPackages: value?.otherPackages === true, cveRecords: value?.cveRecords === true, cveRecordsEvery: value?.cveRecordsEvery === "week" ? "week" : "day",
      publicVersions: value?.publicVersions === true, ownVersions: value?.ownVersions === true,
    };
  }

  /** The organization's package repository. The tokens stay sealed. */
  async packageRepository(tx?: Pick<Database, "execute">): Promise<StoredPackageRepository> {
    const rows = await (tx ?? this.deps.db).execute<Row<{ value: unknown }>>(sql`SELECT value FROM setting WHERE key = ${SETTING_KEYS.packageRepository} ${tx ? sql`FOR UPDATE` : sql``}`);
    const value = rowsOf(rows)[0]?.value as Partial<StoredPackageRepository> | undefined;
    return { caCertificate: value?.caCertificate ?? null, repositories: value?.repositories ?? {} };
  }

  async setPackageRepository(value: StoredPackageRepository, db: Pick<Database, "insert"> = this.deps.db): Promise<void> {
    await db
      .insert(setting)
      .values({ key: SETTING_KEYS.packageRepository, value })
      .onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
  }

  async setFixSources(value: FixSourceSettings, db: Pick<Database, "insert"> = this.deps.db): Promise<void> {
    await db
      .insert(setting)
      .values({ key: SETTING_KEYS.fixSources, value })
      .onConflictDoUpdate({ target: setting.key, set: { value, updatedAt: new Date() } });
  }

  /** Not cached: the sweep reads it once per run, and a stale copy would re-queue the estate. */
  async readVulnWatermark(): Promise<{ fingerprint: string; at: Date } | null> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.vulnWatermark}
    `);
    const value = rowsOf(rows)[0]?.value as { fingerprint?: unknown; at?: unknown } | undefined;
    if (!value || typeof value.fingerprint !== "string" || typeof value.at !== "string") return null;
    const at = new Date(value.at);
    return Number.isNaN(at.getTime()) ? null : { fingerprint: value.fingerprint, at };
  }

  async writeVulnWatermark(value: { fingerprint: string; at: Date }): Promise<void> {
    const stored = { fingerprint: value.fingerprint, at: value.at.toISOString() };
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.vulnWatermark, value: stored })
      .onConflictDoUpdate({ target: setting.key, set: { value: stored, updatedAt: new Date() } });
  }

  /** How many requests go to Xray at the same time; 1 to XRAY_PARALLEL_MAX, default 2. */
  async xrayParallelRequests(): Promise<number> {
    try {
      return (await this.getProviderSettings()).xrayParallelRequests;
    } catch {
      return XRAY_PARALLEL_DEFAULT;
    }
  }

  async setXrayParallelRequests(value: number): Promise<void> {
    const current = await this.getProviderSettings();
    const next = Math.min(XRAY_PARALLEL_MAX, Math.max(1, Math.round(value)));
    await this.writeProviderSettings({ ...current, xrayParallelRequests: next });
  }

  /** Hours within which Xray is asked about every package once; default 24. */
  async xrayRoundHours(): Promise<number> {
    try {
      return (await this.getProviderSettings()).xrayRoundHours;
    } catch {
      return XRAY_ROUND_LIMITS.default;
    }
  }

  async setXrayRoundHours(value: number): Promise<void> {
    const current = await this.getProviderSettings();
    await this.writeProviderSettings({ ...current, xrayRoundHours: value });
  }

  /** What the admin screen reads back. Never the token - only whether one is stored. */
  async xraySettings(): Promise<XraySettings> {
    const stored = await this.getProviderSettings();
    const configured = stored.xray.baseUrl !== "" && stored.xray.username !== "";
    return {
      connection: configured
        ? {
            baseUrl: stored.xray.baseUrl,
            username: stored.xray.username,
            tokenConfigured: stored.xray.tokenEnvelope !== null,
            allowSelfSignedCertificate: stored.xray.allowSelfSignedCertificate,
          }
        : null,
      coverage: stored.coverage,
    };
  }

  /**
   * The data set the Xray scanner is matching against.
   *
   * Xray publishes no database build date, so one is kept here. It moves when the connection
   * changes - new credentials may reach a different server with different data - and
   * never otherwise: which packages are due is decided by when each was last asked about.
   * Deriving it from the current time instead would make every component look stale on every
   * tick and re-scan the whole estate against a shared corporate server continuously.
   */
  async xrayAssessmentEpoch(): Promise<Date> {
    const stored = await this.getProviderSettings();
    const parsed = new Date(stored.assessmentEpoch);
    return Number.isNaN(parsed.getTime()) ? new Date(0) : parsed;
  }

  /**
   * The credentials, decrypted, or null when they cannot be used.
   *
   * The only path in the platform that decrypts a stored secret. Null rather than throwing
   * for a missing or unreadable token: an unusable credential is an operational state the
   * scanner reports as unavailable, not an exception that should escape into a sweep running
   * on a timer with nothing to catch it.
   */
  async xrayCredentials(): Promise<XrayCredentials | null> {
    const stored = await this.getProviderSettings();
    if (stored.xray.baseUrl === "" || stored.xray.tokenEnvelope === null) return null;

    const key = this.deps.config.SECRETS_KEY;
    if (!key) return null;

    try {
      return {
        baseUrl: stored.xray.baseUrl,
        username: stored.xray.username,
        token: openSecret(stored.xray.tokenEnvelope, key),
        allowSelfSigned: stored.xray.allowSelfSignedCertificate,
      };
    } catch {
      // A rotated SECRETS_KEY, or a value edited by hand. Reported by the scanner as an
      // unavailable connection, which is what an administrator can act on.
      return null;
    }
  }

  // -- single sign-on --------------------------------------------------------

  private async getOidc(): Promise<StoredOidc> {
    if (this.oidcCache && this.oidcCache.expiresAt > Date.now()) return this.oidcCache.value;

    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.oidc}
    `);

    const value: StoredOidc = { ...DEFAULT_OIDC };
    const stored = rowsOf(rows)[0]?.value;
    if (stored && typeof stored === "object") {
      const raw = stored as Record<string, unknown>;
      if (typeof raw.issuerUrl === "string") value.issuerUrl = raw.issuerUrl;
      if (typeof raw.clientId === "string") value.clientId = raw.clientId;
      if (typeof raw.clientSecretEnvelope === "string") {
        value.clientSecretEnvelope = raw.clientSecretEnvelope;
      }
      if (typeof raw.enabled === "boolean") value.enabled = raw.enabled;
      if (typeof raw.securityGroupName === "string") value.securityGroupName = raw.securityGroupName;
      if (typeof raw.secretExpiresOn === "string") value.secretExpiresOn = raw.secretExpiresOn;
      if (typeof raw.provisionOnSignIn === "boolean") value.provisionOnSignIn = raw.provisionOnSignIn;
      if (Array.isArray(raw.allowedEmailDomains)) {
        value.allowedEmailDomains = raw.allowedEmailDomains.filter(
          (d): d is string => typeof d === "string" && d !== "",
        );
      }
      if (raw.lastTest && typeof raw.lastTest === "object") {
        value.lastTest = raw.lastTest as OidcDiagnosis;
      }
    }

    this.oidcCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  private async writeOidc(next: StoredOidc): Promise<void> {
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.oidc, value: next })
      .onConflictDoUpdate({ target: setting.key, set: { value: next, updatedAt: new Date() } });
    this.oidcCache = null;
  }

  /** What the admin screen reads back. Never the secret, only whether one is stored. */
  async getOidcSettings(): Promise<OidcSettings> {
    const stored = await this.getOidc();
    if (stored.issuerUrl === "" && stored.clientId === "") {
      return { connection: null, lastTest: stored.lastTest };
    }
    return {
      connection: {
        issuerUrl: stored.issuerUrl,
        clientId: stored.clientId,
        clientSecretConfigured: stored.clientSecretEnvelope !== null,
        enabled: stored.enabled,
        securityGroupName: stored.securityGroupName,
        secretExpiresOn: stored.secretExpiresOn,
        provisionOnSignIn: stored.provisionOnSignIn,
        allowedEmailDomains: stored.allowedEmailDomains,
      },
      lastTest: stored.lastTest,
    };
  }

  /**
   * Saves the connection, encrypting the secret.
   *
   * An omitted secret leaves the stored one alone, which is what lets an administrator correct
   * a typo in the issuer without pasting a credential they may no longer have -- the provider
   * shows it once.
   *
   * Any change clears the recorded verdict. A test result describes the connection it was run
   * against, and leaving a green tick beside an edited issuer would state something nobody
   * checked.
   */
  async setOidcConnection(input: OidcConnectionInput): Promise<void> {
    const current = await this.getOidc();

    let envelope = current.clientSecretEnvelope;
    if (input.clientSecret !== undefined && input.clientSecret !== "") {
      const key = this.deps.config.SECRETS_KEY;
      if (!key) {
        throw new BadRequestError(
          "SECRETS_KEY is not set on this deployment, so a client secret cannot be stored. " +
            "Add it to the environment and restart, then save again.",
        );
      }
      envelope = sealSecret(input.clientSecret, key);
    }

    await this.writeOidc({
      issuerUrl: input.issuerUrl,
      clientId: input.clientId,
      clientSecretEnvelope: envelope,
      enabled: input.enabled,
      securityGroupName: input.securityGroupName ?? null,
      secretExpiresOn: input.secretExpiresOn ?? null,
      provisionOnSignIn: input.provisionOnSignIn,
      allowedEmailDomains: [...new Set(input.allowedEmailDomains)],
      lastTest: null,
    });
  }

  /**
   * Whether, and for which addresses, a directory sign-in may create an account.
   *
   * Read on the sign-in path, which is why it is its own small accessor rather than the whole
   * settings object: the callback has no business holding the client secret's envelope.
   */
  async oidcProvisioning(): Promise<{ enabled: boolean; allowedEmailDomains: string[] }> {
    const stored = await this.getOidc();
    return {
      enabled: stored.provisionOnSignIn,
      allowedEmailDomains: stored.allowedEmailDomains,
    };
  }

  /** Records what the test found, so the screen knows which configuration it describes. */
  async setOidcLastTest(diagnosis: OidcDiagnosis): Promise<void> {
    const current = await this.getOidc();
    await this.writeOidc({ ...current, lastTest: diagnosis });
  }

  /**
   * The connection, decrypted, or null when it cannot be used.
   *
   * The only path besides the Xray credential that decrypts a stored secret. Null rather than
   * throwing for a missing or unreadable one: an unusable credential is an operational state
   * the sign-in route reports as unavailable, not an exception escaping into a redirect the
   * person is already halfway through.
   */
  async oidcClientConfig(): Promise<OidcClientConfig | null> {
    const stored = await this.getOidc();
    if (stored.issuerUrl === "" || stored.clientId === "" || stored.clientSecretEnvelope === null) {
      return null;
    }

    const key = this.deps.config.SECRETS_KEY;
    if (!key) return null;

    try {
      return {
        issuerUrl: stored.issuerUrl,
        clientId: stored.clientId,
        clientSecret: openSecret(stored.clientSecretEnvelope, key),
      };
    } catch {
      // A rotated SECRETS_KEY, or a value edited by hand. Reported by the screen as a
      // connection that needs its secret entered again.
      return null;
    }
  }

  /**
   * Whether the sign-in button should be offered.
   *
   * Requires both the switch and a usable connection. Offering a button that cannot complete
   * sends somebody to the provider and back to an error, and the error arrives after they have
   * authenticated -- which reads as the platform losing their login.
   */
  async oidcEnabled(): Promise<boolean> {
    const stored = await this.getOidc();
    return stored.enabled && (await this.oidcClientConfig()) !== null;
  }

  async setVulnProvider(provider: VulnProvider): Promise<void> {
    const current = await this.getProviderSettings();
    await this.writeProviderSettings({ ...current, provider });
  }

  /**
   * Saves the connection, encrypting the token.
   *
   * An omitted token leaves the stored one alone, which is what lets an administrator
   * correct a typo in the URL without pasting the credential again. Saving *any* change
   * advances the assessment epoch: different credentials may reach a different Xray with
   * different data, so every existing finding is now of unknown provenance and the estate
   * is re-assessed rather than trusted.
   */
  async setXrayConnection(input: XrayConnectionInput): Promise<void> {
    const current = await this.getProviderSettings();

    let envelope = current.xray.tokenEnvelope;
    if (input.token !== undefined && input.token !== "") {
      const key = this.deps.config.SECRETS_KEY;
      if (!key) {
        throw new BadRequestError(
          "SECRETS_KEY is not set on this deployment, so an API token cannot be stored. Add it to the environment and restart, then save again.",
        );
      }
      envelope = sealSecret(input.token, key);
    }

    await this.writeProviderSettings({
      ...current,
      xray: {
        baseUrl: input.baseUrl,
        username: input.username,
        tokenEnvelope: envelope,
        allowSelfSignedCertificate: input.allowSelfSignedCertificate,
      },
      // The connection changed, so what was measured about the old one no longer applies.
      coverage: null,
      assessmentEpoch: new Date().toISOString(),
    });
  }

  /** Records what the probe found, so the platform knows which results it may trust. */
  async setXrayCoverage(coverage: XrayCoverage): Promise<void> {
    const current = await this.getProviderSettings();
    await this.writeProviderSettings({ ...current, coverage });
  }

  private async writeProviderSettings(next: StoredProviderSettings): Promise<void> {
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.vulnProvider, value: next })
      .onConflictDoUpdate({
        target: setting.key,
        set: { value: next, updatedAt: new Date() },
      });
    this.providerCache = null;
  }

  /** Squad rules. A tribe is optional until an administrator makes it required. */
  async getSquadSettings(): Promise<SquadSettings> {
    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.squads}
    `);
    const stored = rowsOf(rows)[0]?.value;
    const raw = stored && typeof stored === "object" ? (stored as Record<string, unknown>) : {};
    return { requireTribe: raw.requireTribe === true };
  }

  async updateSquadSettings(next: SquadSettings): Promise<SquadSettings> {
    await this.deps.db
      .insert(setting)
      .values({ key: SETTING_KEYS.squads, value: next })
      .onConflictDoUpdate({ target: setting.key, set: { value: next, updatedAt: new Date() } });
    return next;
  }

  async vulnScanningEnabled(): Promise<boolean> {
    try {
      return (await this.getVulnSettings()).enabled;
    } catch {
      return false;
    }
  }

  /**
   * Writes one or both vulnerability settings.
   *
   * Returns both the previous and the new value: the caller needs the transition to
   * decide what to do next - switching scanning on is what triggers the initial
   * sweep, and it is also what the audit entry has to record.
   */
  async updateVulnSettings(
    patch: { enabled?: boolean | undefined; intervalHours?: number | undefined },
    actor: Actor | null,
  ): Promise<{ before: VulnSettings; after: VulnSettings }> {
    const before = await this.getVulnSettings();

    const entries: Array<{ key: string; value: unknown }> = [];
    if (patch.enabled !== undefined) {
      entries.push({ key: SETTING_KEYS.vulnEnabled, value: patch.enabled });
    }
    if (patch.intervalHours !== undefined) {
      entries.push({ key: SETTING_KEYS.vulnIntervalHours, value: patch.intervalHours });
    }

    for (const entry of entries) {
      await this.deps.db
        .insert(setting)
        .values({
          key: entry.key,
          value: entry.value,
          updatedByUserId: actor?.id ?? null,
          updatedByEmail: actor?.email ?? null,
        })
        .onConflictDoUpdate({
          target: setting.key,
          set: {
            value: entry.value,
            updatedAt: new Date(),
            updatedByUserId: actor?.id ?? null,
            updatedByEmail: actor?.email ?? null,
          },
        });
    }

    // Dropped rather than patched: the next read repopulates from the table, so a
    // failed write can never leave the cache asserting something that was not stored.
    this.cache = null;
    const after = await this.getVulnSettings();
    return { before, after };
  }

  /** Test and toggle helper: forces the next read to hit the database. */
  invalidate(): void {
    this.cache = null;
  }

  /**
   * Malicious-package detection settings.
   *
   * Re-validated on read against the write schema, exactly as the report settings are and for
   * the same reason: `feedUrl` decides where the server opens an outbound connection and
   * `alertRecipients` decides who receives mail, so neither may be settable by writing a bad
   * row straight into the table.
   *
   * A field that fails validation falls back to its default instead of throwing, because an
   * admin page that cannot open is a worse failure than a setting that reverted.
   */
  async getMaliciousSettings(): Promise<MaliciousSettings> {
    if (this.maliciousCache && this.maliciousCache.expiresAt > Date.now()) {
      return this.maliciousCache.value;
    }

    const rows = await this.deps.db.execute<Row<{ value: unknown }>>(sql`
      SELECT value FROM setting WHERE key = ${SETTING_KEYS.maliciousDetection}
    `);

    const stored = rowsOf(rows)[0]?.value;
    // Deliberately not annotated as MaliciousSettings: the field-by-field merge below
    // indexes it by string, which the declared interface has no signature for.
    const value = { ...DEFAULT_MALICIOUS_SETTINGS };

    if (stored && typeof stored === "object") {
      // Zod 4 keeps a refined object a ZodObject, so the shape is read directly.
      for (const [key, fieldSchema] of Object.entries(updateMaliciousSettingsSchema.shape)) {
        const candidate = (stored as Record<string, unknown>)[key];
        if (candidate === undefined) continue;
        const field = fieldSchema.safeParse(candidate);
        if (field.success) (value as Record<string, unknown>)[key] = field.data;
      }
    }

    this.maliciousCache = { value, expiresAt: Date.now() + SettingsService.CACHE_TTL_MS };
    return value;
  }

  async updateMaliciousSettings(
    patch: Partial<MaliciousSettings>,
    actor: Actor | null,
  ): Promise<{ before: MaliciousSettings; after: MaliciousSettings }> {
    const before = await this.getMaliciousSettings();
    // Merged rather than replaced, so a PATCH that changes the interval cannot silently
    // clear a recipient list somebody else configured.
    const merged: MaliciousSettings = { ...before, ...patch };

    await this.deps.db
      .insert(setting)
      .values({
        key: SETTING_KEYS.maliciousDetection,
        value: merged,
        updatedByUserId: actor?.id ?? null,
        updatedByEmail: actor?.email ?? null,
      })
      .onConflictDoUpdate({
        target: setting.key,
        set: {
          value: merged,
          updatedAt: new Date(),
          updatedByUserId: actor?.id ?? null,
          updatedByEmail: actor?.email ?? null,
        },
      });

    this.maliciousCache = null;
    return { before, after: await this.getMaliciousSettings() };
  }

}
