import { sql } from "drizzle-orm";
import type {
  VulnDbUpdateAttempt,
  VulnDbUpdateOutcome,
  VulnDbUpdateTrigger,
  VulnScannerStatus,
  VulnScanStatus,
} from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import { vulnDbUpdate } from "../../db/schema.js";
import type { ScannerAvailability, ScannerDbStatus, VulnerabilityScanner } from "../../services/scanner/index.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import type { Actor } from "../admin/audit.service.js";
import { ofBuilds } from "../repositories/packages/only.js";
import type { SettingsService } from "../settings/settings.service.js";

/**
 * Owns the vulnerability database: its state, its updates, and the record of every
 * attempt to change it.
 *
 * The governing rule for this whole class is that **nothing here may break anything
 * else**. A missing binary, an unreachable listing URL, a corrupt archive and an
 * expired database are all states to report, never exceptions to propagate. Ingest
 * still returns 201, search still works, and the dashboards still render - the only
 * thing affected by a failure here is vulnerability data itself.
 */

/**
 * How long an unfinished attempt is treated as still running.
 *
 * Also the crash-recovery window: a process killed mid-download leaves a row with no
 * `finished_at`, and without a cutoff that row would block updates forever. An hour
 * comfortably exceeds a 141 MB download on a slow link while still self-healing
 * within one scheduled interval.
 */
const IN_PROGRESS_CUTOFF = sql`interval '1 hour'`;

/** How old the remembered scanner state may be before a page load starts a refresh of it. */
const SCANNER_STATE_FRESH_MS = 60_000;

interface ScannerState {
  available: boolean;
  database: ScannerDbStatus;
}

/** The same for the scanning page, which shows more of it. */
const REPORT_FRESH_MS = 15_000;

interface ScannerReport {
  availability: ScannerAvailability;
  database: ScannerDbStatus;
  listingUrl: string;
  scanners: VulnScannerStatus[];
  at: number;
}

interface UpdateRow {
  id: string;
  started_at: Date | string;
  finished_at: Date | string | null;
  trigger: VulnDbUpdateTrigger;
  outcome: VulnDbUpdateOutcome | null;
  message: string | null;
  db_built_before: Date | string | null;
  db_built_after: Date | string | null;
  schema_version: string | null;
  source_url: string | null;
  actor_email: string | null;
}

function toAttempt(row: UpdateRow): VulnDbUpdateAttempt {
  return {
    id: row.id,
    startedAt: toIso(row.started_at)!,
    finishedAt: toIso(row.finished_at),
    trigger: row.trigger,
    outcome: row.outcome,
    message: row.message,
    dbBuiltBefore: toIso(row.db_built_before),
    dbBuiltAfter: toIso(row.db_built_after),
    schemaVersion: row.schema_version,
    sourceUrl: row.source_url,
    actorEmail: row.actor_email,
  };
}

export interface UpdateAttemptResult {
  outcome: VulnDbUpdateOutcome | "busy";
  message: string;
  attempt: VulnDbUpdateAttempt | null;
  /** True when a database was actually installed, so the caller knows to re-sweep. */
  databaseChanged: boolean;
}

export class VulnDbService {
  /** True while databases are being downloaded or put in place. Matching goes on meanwhile. */
  private running = false;

  /** The last answer the scanner programs gave about themselves. @see summary */
  private remembered: { state: ScannerState; at: number } | null = null;
  private reading: Promise<ScannerState> | null = null;
  /** The last full answer, for the scanning page. @see status */
  private report: ScannerReport | null = null;
  private reporting: Promise<ScannerReport> | null = null;
  private reportOutdated = false;

  constructor(
    private readonly deps: {
      db: Database;
      config: Config;
      scanner: VulnerabilityScanner;
      settings: SettingsService;
    },
  ) {}

  /** @see running */
  get updating(): boolean {
    return this.running;
  }

  // -------------------------------------------------------------------------
  // Status
  // -------------------------------------------------------------------------

  /**
   * The complete picture for the admin panel.
   *
   * Assembled from four independent sources - the settings row, the binary, the
   * database on disk, and the update history - and reported separately rather than
   * reduced to a single "healthy" flag, because an administrator needs to know
   * *which* of them to fix.
   */
  /*
    Everything except the active provider, which this service has no business knowing.
    It describes the *local database*; which database is the authority is a settings
    question, and the route that assembles the payload answers it.
  */
  /*
    The scanners' own part is the last known answer, and reading it again is started without
    being waited for: starting their programs takes ten seconds on a server that is scanning.
    The answer says when it was read and whether a newer one is on its way. `fresh` waits, for
    a caller that acts on the answer.
  */
  async status(options: { fresh?: boolean } = {}): Promise<Omit<VulnScanStatus, "provider" | "xray">> {
    let report = this.report;
    if (options.fresh || report === null) {
      report = await this.readReport();
    } else if (this.reportOutdated || Date.now() - report.at > REPORT_FRESH_MS) {
      // Nobody waits for this one, so a failure must not surface as an unhandled rejection.
      this.readReport().catch(() => {});
    }
    const { availability, database: dbStatus, listingUrl } = report;
    const [settings, switchedOn, last, lastSuccessful, inProgress, coverage] = await Promise.all([
      this.deps.settings.getVulnSettings(),
      this.deps.settings.vulnScanners(),
      this.lastAttempt(false),
      this.lastAttempt(true),
      this.isUpdateInProgress(),
      this.coverage(dbStatus.builtAt),
    ]);
    // A scanner switched on or off since the last reading is left out until it has been asked.
    const scanners = report.scanners.filter((s) => s.enabled === switchedOn[s.name]);

    /*
     * The next check is derived from the last attempt rather than tracked, so it
     * cannot drift from reality after a restart. Null when scanning is off, because
     * the scheduler genuinely is not running - showing a future time for something
     * that will not happen would be a lie.
     */
    let nextCheckAt: string | null = null;
    if (settings.enabled) {
      const base = last ? new Date(last.startedAt).getTime() : Date.now();
      nextCheckAt = new Date(base + settings.intervalHours * 60 * 60 * 1000).toISOString();
    }

    return {
      enabled: settings.enabled,
      scanners,
      scannersCheckedAt: new Date(report.at).toISOString(),
      scannersRefreshing: this.reporting !== null,
      scanner: {
        available: availability.available,
        version: availability.version,
        path: availability.path,
        resolvedBy: availability.resolvedBy,
        attempts: availability.attempts,
      },
      database: this.describeDatabase(dbStatus),
      updates: {
        intervalHours: settings.intervalHours,
        listingUrl,
        nextCheckAt,
        last,
        lastSuccessful,
        inProgress,
      },
      coverage,
    };
  }

  /**
   * The part of the status every page needs: is there a scanner, how old is its database, how
   * far has the sweep got.
   *
   * Separate from `status()` because of what that costs. Asking the scanners starts their
   * programs, which takes well under a second on an idle server and ten on one that is in the
   * middle of a sweep - and every page waits for this answer before it draws a vulnerability
   * figure. So the programs' answer is remembered: a page load is served the last one and, when
   * that is over a minute old, starts a refresh without waiting for it. Sweep progress is read
   * from the database each time.
   *
   * `status()` does the same for the scanning page, with a shorter memory.
   */
  async summary(): Promise<{
    scannerAvailable: boolean;
    database: VulnScanStatus["database"];
    coverage: VulnScanStatus["coverage"];
  }> {
    const known = this.remembered;
    let state: ScannerState;
    if (known === null) {
      state = await this.readScannerState();
    } else {
      state = known.state;
      if (Date.now() - known.at > SCANNER_STATE_FRESH_MS) {
        // Nobody waits for this one, so a failure must not surface as an unhandled rejection.
        // The last good answer stays, and the next page load tries again.
        this.readScannerState().catch(() => {});
      }
    }
    return {
      scannerAvailable: state.available,
      database: this.describeDatabase(state.database),
      coverage: await this.coverage(state.database.builtAt),
    };
  }

  /** Drops the remembered answer, after anything that changes the database or the scanners. */
  forgetScannerState(): void {
    this.remembered = null;
    // A read already under way may have looked before the change, so it must not be kept.
    this.reading = null;
    this.reportOutdated = true;
    this.reporting = null;
  }

  /** Reads everything the scanning page shows about the scanners, once however many callers wait. */
  private readReport(): Promise<ScannerReport> {
    if (this.reporting) return this.reporting;
    const { scanner } = this.deps;
    const read: Promise<ScannerReport> = Promise.all([
      scanner.availability(),
      scanner.dbStatus(),
      // Falls back to the configured base if the binary cannot be asked for its schema.
      // Showing the wrong-but-close URL beats showing none.
      scanner.listingUrl().catch(() => this.listingUrlFallback()),
      scanner.memberStatuses?.() ?? Promise.resolve([]),
    ])
      .then(([availability, database, listingUrl, scanners]) => {
        const report = { availability, database, listingUrl, scanners, at: Date.now() };
        if (this.reporting === read) {
          this.report = report;
          this.reportOutdated = false;
        }
        return report;
      })
      .finally(() => {
        if (this.reporting === read) this.reporting = null;
      });
    this.reporting = read;
    return read;
  }

  /** Asks the scanner programs, once however many callers are waiting. */
  private readScannerState(): Promise<ScannerState> {
    if (this.reading) return this.reading;
    const read = Promise.all([this.deps.scanner.availability(), this.deps.scanner.dbStatus()])
      .then(([availability, database]) => {
        const state = { available: availability.available, database };
        if (this.reading === read) this.remembered = { state, at: Date.now() };
        return state;
      })
      .finally(() => {
        if (this.reading === read) this.reading = null;
      });
    this.reading = read;
    return read;
  }

  private describeDatabase(db: ScannerDbStatus): VulnScanStatus["database"] {
    const ageHours =
      db.builtAt === null ? null : Math.max(0, (Date.now() - db.builtAt.getTime()) / (60 * 60 * 1000));
    return {
      present: db.present,
      builtAt: db.builtAt?.toISOString() ?? null,
      schemaVersion: db.schemaVersion,
      valid: db.valid,
      error: db.error,
      ageHours: ageHours === null ? null : Math.round(ageHours * 10) / 10,
      path: db.path,
    };
  }

  /**
   * Fallback listing URL for display when the binary cannot be asked for its schema.
   *
   * The scanner derives the real URL from the binary's supported schema; this is only
   * used when there is no binary to ask, where showing the configured base is more
   * useful than showing nothing.
   */
  private listingUrlFallback(): string {
    return `${this.deps.config.GRYPE_DB_UPDATE_URL.replace(/\/+$/, "")}/v6/latest.json`;
  }

  /**
   * Sweep progress against the installed database build.
   *
   * `pending` is derived from the same predicate the sweep claims on, so the number an
   * administrator sees is exactly the work that remains rather than a separately
   * maintained counter that could disagree with it.
   */
  private async coverage(dbBuiltAt: Date | null): Promise<VulnScanStatus["coverage"]> {
    const watermark = dbBuiltAt ? sql`${dbBuiltAt.toISOString()}::timestamptz` : sql`NULL::timestamptz`;

    const rows = await this.deps.db.execute<Row<{ scanned: number | string; pending: number | string; never: number | string }>>(sql`
      SELECT
        count(*) FILTER (
          WHERE c.vuln_scanned_at IS NOT NULL
            AND (${watermark} IS NULL OR c.vuln_db_built_at >= ${watermark})
        )::int AS scanned,
        count(*) FILTER (
          WHERE c.vuln_scanned_at IS NULL
             OR c.vuln_db_built_at IS NULL
             OR (${watermark} IS NOT NULL AND c.vuln_db_built_at < ${watermark})
        )::int AS pending,
        count(*) FILTER (WHERE c.vuln_scanned_at IS NULL)::int AS never
      FROM component c WHERE ${ofBuilds(sql`c.id`)}
    `);

    const row = rowsOf(rows)[0];
    return {
      scanned: Number(row?.scanned ?? 0),
      pending: Number(row?.pending ?? 0),
      neverChecked: Number(row?.never ?? 0),
      // Filled in by the worker, which owns the in-process sweep state.
      sweeping: false,
      lastSweepFinishedAt: null,
    };
  }

  async lastAttempt(successfulOnly: boolean): Promise<VulnDbUpdateAttempt | null> {
    const condition = successfulOnly
      ? sql`AND u.outcome IN ('updated', 'imported')`
      : sql``;
    const rows = await this.deps.db.execute<Row<UpdateRow>>(sql`
      SELECT u.id, u.started_at, u.finished_at, u.trigger, u.outcome, u.message,
             u.db_built_before, u.db_built_after, u.schema_version, u.source_url, u.actor_email
      FROM vuln_db_update u
      WHERE u.finished_at IS NOT NULL ${condition}
      ORDER BY u.started_at DESC
      LIMIT 1
    `);
    const row = rowsOf(rows)[0];
    return row ? toAttempt(row) : null;
  }

  async history(limit: number): Promise<VulnDbUpdateAttempt[]> {
    const rows = await this.deps.db.execute<Row<UpdateRow>>(sql`
      SELECT u.id, u.started_at, u.finished_at, u.trigger, u.outcome, u.message,
             u.db_built_before, u.db_built_after, u.schema_version, u.source_url, u.actor_email
      FROM vuln_db_update u
      ORDER BY u.started_at DESC
      LIMIT ${limit}
    `);
    return rowsOf(rows).map(toAttempt);
  }

  /**
   * Closes out update attempts left unfinished by a crash or restart.
   *
   * Called once at boot. An attempt with no `finished_at` holds the claim that stops
   * another update starting, so a process killed mid-download - which `tsx watch` does on
   * every edit, and a container restart does in production - would otherwise block the
   * Update button for the full hour of the in-progress cutoff. That is a genuinely
   * confusing state: the panel says an update is running when nothing is.
   *
   * Safe with several replicas even though it is unconditional. If a peer really is still
   * downloading, its own `finish()` writes the true outcome to the same row afterwards, so
   * the worst case is an "interrupted" row that corrects itself rather than a lost update.
   */
  async reconcileInterruptedUpdates(): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      UPDATE vuln_db_update
      SET finished_at = now(),
          outcome = 'failed',
          message = COALESCE(message, 'Interrupted - the service restarted while this update was running.')
      WHERE finished_at IS NULL
      RETURNING id
    `);
    return rowsOf(rows).length;
  }

  async isUpdateInProgress(): Promise<boolean> {
    const rows = await this.deps.db.execute<Row<{ live: number | string }>>(sql`
      SELECT count(*)::int AS live FROM vuln_db_update
      WHERE finished_at IS NULL AND started_at > now() - ${IN_PROGRESS_CUTOFF}
    `);
    return Number(rowsOf(rows)[0]?.live ?? 0) > 0;
  }

  // -------------------------------------------------------------------------
  // Updating
  // -------------------------------------------------------------------------

  /**
   * Claims the right to run an update.
   *
   * A conditional insert rather than a lock: the `WHERE NOT EXISTS` and the insert are
   * one statement, so two replicas racing cannot both win, and the claim is visible in
   * the history table as an in-flight attempt rather than living in a lock nobody can
   * inspect. Returns null when another attempt is already running.
   *
   * This is the one place in the feature that genuinely needs mutual exclusion: the
   * download is 141 MB, and two of them at once would waste bandwidth and race to
   * write the same database directory.
   */
  private async claim(
    trigger: VulnDbUpdateTrigger,
    actor: Actor | null,
  ): Promise<string | null> {
    const rows = await this.deps.db.execute<Row<{ id: string }>>(sql`
      INSERT INTO vuln_db_update (trigger, actor_user_id, actor_email)
      SELECT ${trigger},
             ${actor?.id ?? null}::uuid,
             ${actor?.email ?? null}::text
      WHERE NOT EXISTS (
        SELECT 1 FROM vuln_db_update
        WHERE finished_at IS NULL AND started_at > now() - ${IN_PROGRESS_CUTOFF}
      )
      RETURNING id
    `);
    return rowsOf(rows)[0]?.id ?? null;
  }

  private async finish(
    id: string,
    result: {
      outcome: VulnDbUpdateOutcome;
      message: string;
      builtBefore: Date | null;
      builtAfter: Date | null;
      schemaVersion: string | null;
      sourceUrl: string | null;
    },
  ): Promise<VulnDbUpdateAttempt | null> {
    this.forgetScannerState();
    const rows = await this.deps.db.execute<Row<UpdateRow>>(sql`
      UPDATE vuln_db_update
      SET finished_at = now(),
          outcome = ${result.outcome},
          message = ${result.message},
          db_built_before = ${result.builtBefore?.toISOString() ?? null}::timestamptz,
          db_built_after = ${result.builtAfter?.toISOString() ?? null}::timestamptz,
          schema_version = ${result.schemaVersion},
          source_url = ${result.sourceUrl}
      WHERE id = ${id}::uuid
      RETURNING id, started_at, finished_at, trigger, outcome, message,
                db_built_before, db_built_after, schema_version, source_url, actor_email
    `);
    const row = rowsOf(rows)[0];
    return row ? toAttempt(row) : null;
  }

  /**
   * Runs a database update.
   *
   * Order of checks is chosen so the message an administrator sees names the actual
   * problem: no binary is reported as no binary, and no route to the listing is
   * reported with the exact URL rather than as a generic download failure.
   */
  async update(trigger: VulnDbUpdateTrigger, actor: Actor | null): Promise<UpdateAttemptResult> {
    const availability = await this.deps.scanner.availability();
    if (!availability.available) {
      return {
        outcome: "failed",
        message:
          "No vulnerability scanner is available, so no database can be updated. " +
          "See the scanner status for where each one was looked for.",
        attempt: null,
        databaseChanged: false,
      };
    }

    const id = await this.claim(trigger, actor);
    if (id === null) {
      return {
        outcome: "busy",
        message: "A database update is already running.",
        attempt: null,
        databaseChanged: false,
      };
    }

    this.running = true;
    try {
      const result = await this.deps.scanner.updateDb();
      const attempt = await this.finish(id, result);
      return {
        outcome: result.outcome,
        message: result.message,
        attempt,
        databaseChanged: result.outcome === "updated",
      };
    } catch (err) {
      // Should be unreachable: the scanner resolves rather than throws for
      // operational failures. Recorded anyway, because leaving the claim unfinished
      // would block updates for an hour.
      const message = err instanceof Error ? err.message : String(err);
      const attempt = await this.finish(id, {
        outcome: "failed",
        message: message.slice(0, 2000),
        builtBefore: null,
        builtAfter: null,
        schemaVersion: null,
        sourceUrl: null,
      });
      return { outcome: "failed", message, attempt, databaseChanged: false };
    } finally {
      this.running = false;
    }
  }

  /** Installs a database from an uploaded archive. The air-gapped path. */
  async importArchive(archivePath: string, actor: Actor | null): Promise<UpdateAttemptResult> {
    const availability = await this.deps.scanner.availability();
    if (!availability.available) {
      return {
        outcome: "failed",
        message: "No vulnerability scanner is available, so a database cannot be imported.",
        attempt: null,
        databaseChanged: false,
      };
    }

    const id = await this.claim("import", actor);
    if (id === null) {
      return {
        outcome: "busy",
        message: "A database update is already running.",
        attempt: null,
        databaseChanged: false,
      };
    }

    this.running = true;
    try {
      const result = await this.deps.scanner.importDb(archivePath);
      const attempt = await this.finish(id, result);
      return {
        outcome: result.outcome,
        message: result.message,
        attempt,
        databaseChanged: result.outcome === "imported",
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const attempt = await this.finish(id, {
        outcome: "failed",
        message: message.slice(0, 2000),
        builtBefore: null,
        builtAfter: null,
        schemaVersion: null,
        sourceUrl: archivePath,
      });
      return { outcome: "failed", message, attempt, databaseChanged: false };
    } finally {
      this.running = false;
    }
  }
}
