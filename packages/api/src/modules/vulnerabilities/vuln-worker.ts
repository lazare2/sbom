import type { Logger } from "../ingestion/ingestion.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import type { SweepOutcome, SweepService } from "./sweep.service.js";
import type { VulnDbService } from "./vuln-db.service.js";
import type { XrayLane } from "./xray-lane.js";

/**
 * Background driver for vulnerability scanning.
 *
 * Owns three triggers, all of which converge on the same two operations - update the
 * database if it is due, then bring the component set up to date:
 *
 *   - the schedule (default every 3 hours, admin-editable)
 *   - an ingest, so a newly received SBOM's packages are matched within seconds
 *   - enabling the feature, which is the moment a fresh install first needs a database
 *
 * Every path is fire-and-forget and swallows its own failures. Nothing here may
 * surface as an error anywhere else in the platform: an unreachable listing URL, a
 * missing binary or a failed sweep must leave ingestion, search, the dashboards and
 * the analytics report working exactly as they do with the feature switched off.
 */

/**
 * How often the worker wakes to ask whether anything is due.
 *
 * A heartbeat rather than an interval timer set to the configured period, because the
 * period is admin-editable at runtime: changing it from 3 hours to 30 minutes takes
 * effect on the next heartbeat instead of requiring the timer to be torn down and
 * rebuilt, and a restart cannot lose or double-fire a scheduled check.
 */
const HEARTBEAT_MS = 60_000;

/**
 * Delay before the first heartbeat after boot.
 *
 * Long enough to stay out of the way of startup - migrations, seeding, the first
 * requests - and short enough that a container which was off for a week notices
 * promptly rather than waiting a full interval.
 */
const STARTUP_DELAY_MS = 60_000;

/**
 * Waits between attempts to fetch a database a switched-on scanner has never had. The first is
 * made at once; one that keeps failing (no route, no disk space) is not retried every minute.
 */
const MISSING_RETRY_MS = [5, 15, 60].map((minutes) => minutes * 60_000);

export class VulnWorker {
  private timer: NodeJS.Timeout | null = null;
  /** One guard each, so a download, a re-check and Xray never wait for one another. */
  private readonly busy = new Set<"update" | "sweep" | "xray" | "recount">();
  private missing = { attempts: 0, nextAt: 0 };
  private recommendationsChecked = false;
  private checkingRecommendations = false;
  private checkAgain = false;
  /** Logged once per transition so a permanently offline server does not fill the log. */
  private lastUnavailableReason: string | null = null;

  constructor(
    private readonly deps: {
      settings: SettingsService;
      vulnDb: VulnDbService;
      sweep: SweepService;
      xrayLane: XrayLane;
      /** Puts recommended versions to the scanner ahead of anybody opening a page that names them. */
      checkRecommendations: () => Promise<void>;
      logger: Logger;
    },
  ) {}

  /** Begins the heartbeat. Safe to call once; a second call is ignored. */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick("scheduled"), HEARTBEAT_MS);
    // Never keeps the process alive: a pending heartbeat must not delay shutdown.
    this.timer.unref();

    const initial = setTimeout(() => void this.tick("startup"), STARTUP_DELAY_MS);
    initial.unref();
    void this.recount("startup");
    // So the first administrator to open the scanning page does not wait for the programs to start.
    void this.deps.settings
      .vulnScanningEnabled()
      .then((on) => (on ? this.deps.vulnDb.status() : undefined))
      .catch(() => undefined);
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  get sweeping(): boolean {
    return this.deps.sweep.isRunning;
  }

  get lastSweepFinishedAt(): Date | null {
    return this.deps.sweep.finishedAt;
  }

  /**
   * One heartbeat: starts whichever of the three jobs is not still running from an earlier one.
   * Skipped rather than queued, so nothing stacks up behind a re-check that takes an hour.
   */
  private async tick(reason: "scheduled" | "startup"): Promise<void> {
    if (!(await this.deps.settings.vulnScanningEnabled().catch(() => false))) return;
    void this.recount(reason);
    void this.once("update", reason, async () => {
      if (await this.maybeUpdateDatabase(reason)) this.requestSweepAfterDbChange();
    });
    void this.once("sweep", reason, () => this.runSweep(reason));
    void this.once("xray", reason, () => this.deps.xrayLane.beat());
  }

  /** After an upgrade that corrected stored findings; does nothing at any other time. */
  private async recount(reason: string): Promise<void> {
    if (!(await this.deps.settings.vulnScanningEnabled().catch(() => false))) return;
    await this.once("recount", reason, async () => {
      await this.deps.sweep.recountAfterUpgrade();
      await this.deps.sweep.workOutFixes();
    });
  }

  private async once(job: "update" | "sweep" | "xray" | "recount", reason: string, work: () => Promise<void>): Promise<void> {
    if (this.busy.has(job)) return;
    this.busy.add(job);
    try {
      await work();
    } catch (err) {
      this.deps.logger.warn({ err, reason, job }, "vulnerability worker job failed");
    } finally {
      this.busy.delete(job);
    }
  }

  /**
   * Updates the database when the configured interval has elapsed, or when none is
   * installed at all.
   *
   * The "no database installed" case bypasses the schedule on purpose: a fresh install
   * that has just had scanning enabled should not sit idle for three hours before
   * fetching the thing it needs to do any work.
   */
  private async maybeUpdateDatabase(reason: "scheduled" | "startup" | "enable"): Promise<boolean> {
    const settings = await this.deps.settings.getVulnSettings();

    const scanners = await this.deps.settings.vulnScanners();

    // Xray has nothing to download, and its own pace (`xray-lane.ts`).
    if (!scanners.grype && !scanners.trivy && !scanners.osv) return false;

    const status = await this.deps.vulnDb.status({ fresh: true });

    if (!status.scanner.available) {
      this.noteUnavailable(
        "no scanner available",
        "vulnerability scanning is enabled but no scanner binary was found",
      );
      return false;
    }

    /*
      Due when the interval has passed - or straight away when a switched-on local scanner
      has no database yet. With several scanners "a database is present" is no longer the
      same as "every database is present", and a newly enabled Trivy must not wait hours for
      its first download because Grype already has one.
    */
    const missingDatabase = !status.database.present || status.scanners.some(
      (s) => s.enabled && s.name !== "xray" && s.available && !s.database.present,
    );
    if (!missingDatabase || reason === "enable") this.missing = { attempts: 0, nextAt: 0 };
    const due =
      (missingDatabase && Date.now() >= this.missing.nextAt) ||
      status.updates.last === null ||
      Date.now() - new Date(status.updates.last.startedAt).getTime() >=
        settings.intervalHours * 60 * 60 * 1000;

    if (!due) return false;

    const trigger = reason === "enable" ? "enable" : reason === "startup" ? "startup" : "scheduled";
    if (missingDatabase) {
      const wait = MISSING_RETRY_MS[Math.min(this.missing.attempts, MISSING_RETRY_MS.length - 1)]!;
      this.missing = { attempts: this.missing.attempts + 1, nextAt: Date.now() + wait };
    }
    const result = await this.deps.vulnDb.update(trigger, null);

    if (result.outcome === "unreachable") {
      /*
       * Expected on an air-gapped deployment, and deliberately not an error. The
       * message - which names the exact URL - is recorded in the update history and
       * shown in the admin panel, which is where an administrator can act on it. A log
       * line every interval, forever, would be noise.
       */
      this.noteUnavailable(result.message, result.message);
      return false;
    }

    this.lastUnavailableReason = null;
    if (result.outcome === "updated") {
      this.deps.logger.info(
        { outcome: result.outcome, builtAfter: result.attempt?.dbBuiltAfter },
        "vulnerability database updated; every package will be rematched",
      );
      return true;
    }
    return false;
  }

  /** Logs a persistent problem only when the reason changes. */
  private noteUnavailable(key: string, message: string): void {
    if (this.lastUnavailableReason === key) return;
    this.lastUnavailableReason = key;
    this.deps.logger.warn({ reason: message }, "vulnerability scanning cannot run");
  }

  private async runSweep(reason: string): Promise<void> {
    this.noteSwept(await this.deps.sweep.sweep({ reason }), reason);
  }

  private noteSwept(outcome: SweepOutcome, reason: string): void {
    if (outcome.status === "failed") {
      this.deps.logger.warn({ reason, message: outcome.message }, "vulnerability sweep reported a failure");
    }
    // New findings move the recommended versions, and a new database re-matches everything. The
    // first sweep after a start counts too: the last run may have stopped before checking.
    if (outcome.status === "completed" && (outcome.componentsScanned > 0 || !this.recommendationsChecked)) {
      this.recommendationsChecked = true;
      this.startRecommendationCheck();
    }
  }

  /**
   * Detached, so a heartbeat is not held up by it. One at a time; a request made meanwhile runs
   * once more afterwards, for whatever arrived since.
   */
  private startRecommendationCheck(): void {
    if (this.checkingRecommendations) {
      this.checkAgain = true;
      return;
    }
    this.checkingRecommendations = true;
    void (async () => {
      try {
        do {
          this.checkAgain = false;
          await this.deps.checkRecommendations();
        } while (this.checkAgain);
      } catch (err) {
        this.deps.logger.warn({ err }, "checking recommended versions ahead of time failed");
      } finally {
        this.checkingRecommendations = false;
      }
    })();
  }

  // -------------------------------------------------------------------------
  // External triggers
  // -------------------------------------------------------------------------

  /**
   * Called after an SBOM is ingested.
   *
   * Fire-and-forget by design: the ingest endpoint has already returned 201, and the
   * whole point of the asynchronous decision is that a pipeline never waits on Grype.
   * Usually only the packages new to the platform need matching, so this is normally a
   * few seconds of work rather than a full sweep.
   *
   * Xray is asked at the same time and adds its answers when they come.
   */
  requestSweepAfterIngest(): void {
    void (async () => {
      try {
        if (!(await this.deps.settings.vulnScanningEnabled())) return;
        this.requestXray();
        this.noteSwept(await this.deps.sweep.sweepNew("ingest"), "ingest");
      } catch (err) {
        this.deps.logger.warn({ err }, "post-ingest vulnerability sweep failed");
      }
    })();
  }

  /** Asks Xray about whatever it has not seen, now rather than at the next heartbeat. */
  requestXray(options: { again?: boolean } = {}): void {
    if (options.again) this.deps.xrayLane.resume();
    this.deps.xrayLane.checkNew().catch((err: unknown) => this.deps.logger.warn({ err }, "asking Xray failed"));
  }

  /**
   * Called when an administrator switches scanning on.
   *
   * Fetches a database if none is installed, then matches everything already in the
   * estate. Without the backfill, enabling the feature would appear to do nothing -
   * the packages are all already ingested, so there would be no new SBOM to trigger a
   * match - and the reasonable conclusion would be that it is broken.
   *
   * Runs detached so the settings request returns immediately; progress is visible
   * through the coverage figures in the admin panel.
   */
  requestBackfillAfterEnable(): void {
    void (async () => {
      try {
        if (!(await this.deps.settings.vulnScanningEnabled())) return;
        this.requestXray({ again: true });
        // What is installed is used at once; a download that brings more starts another sweep.
        void this.runSweep("enable").catch((err: unknown) => this.deps.logger.warn({ err }, "sweep after enabling failed"));
        if (await this.maybeUpdateDatabase("enable")) await this.runSweep("enable");
      } catch (err) {
        this.deps.logger.warn({ err }, "vulnerability backfill after enabling failed");
      }
    })();
  }

  /**
   * Called after a database is installed by hand from the admin panel.
   *
   * A new database makes every previously matched component pending again, by virtue of
   * the build timestamp having moved - so this is a plain sweep, with nothing to
   * enqueue or invalidate.
   */
  requestSweepAfterDbChange(): void {
    void (async () => {
      try {
        if (!(await this.deps.settings.vulnScanningEnabled())) return;
        await this.runSweep("database-changed");
      } catch (err) {
        this.deps.logger.warn({ err }, "vulnerability sweep after a database change failed");
      }
    })();
  }

  /** Called after a suppression is added or removed, to rebuild the affected counts. */
  requestSummaryRefresh(): void {
    void (async () => {
      try {
        if (!(await this.deps.settings.vulnScanningEnabled())) return;
        await this.deps.sweep.refreshAfterSuppressionChange();
      } catch (err) {
        this.deps.logger.warn({ err }, "recomputing vulnerability summaries failed");
      }
    })();
  }
}
