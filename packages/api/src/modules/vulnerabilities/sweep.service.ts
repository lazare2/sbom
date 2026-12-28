import { changedLists, changedRecords, decisionValues, fixColumns, FIXES_MARK, forgetChangedLists, readFixSources, textArray, workOutPage } from "./fix-answers.js";
import { sql } from "drizzle-orm";
import { vulnScanners, type FindingSourceDetail } from "@sbom/shared";
import type { Config } from "../../config.js";
import type { Database } from "../../db/client.js";
import type {
  ParsedFinding,
  ScannablePackage,
  ScannerAvailability,
  VulnerabilityScanner,
} from "../../services/scanner/index.js";
import { inARepository, ofBuilds, onlyInRepositories, takenOverByBuilds } from "../repositories/packages/only.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import type { Logger } from "../ingestion/ingestion.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { SEVERITY_RANK } from "../../services/scanner/merge.js";
import { highestCvss, highestSeverity, isMalwareFinding, SCOPE_GROUP_EXPR } from "./scope.js";

/**
 * The match sweep: brings every package up to date against the installed database.
 *
 * There is no job queue. The work list is derived from two columns on `component`:
 *
 *   vuln_scanned_at IS NULL            -- never matched
 *   OR vuln_db_built_at IS NULL        -- matched before provenance was recorded
 *   OR vuln_db_built_at < <db build>   -- matched against an older database
 *
 * That single predicate covers every case that needs work - a newly ingested package,
 * the first time scanning is enabled, a freshly published database, and a sweep that
 * was killed halfway - and it is why a restart needs no recovery logic: there was
 * never a queue to lose, only a fact to recompute.
 *
 * It is also why "when the database updates, every package gets rescanned" costs
 * nothing to implement. Installing a new database moves the build timestamp, which
 * makes every previously-scanned component match the predicate again. Nothing has to
 * enumerate or enqueue anything.
 */

/** Bind-parameter ceiling is 65535; these keep the widest insert comfortably under it. */
const VULN_UPSERT_CHUNK = 500;
const FINDING_UPSERT_CHUNK = 1000;
const ADVISORY_REFRESH_CHUNK = 5000;

/** Set by migration 0060; see `recountAfterUpgrade`. */
const RECOUNT_MARK = "vulnerabilities.recount";

/** What two packages' findings of one advisory together say about it, in either order. */
function sharedFacts(a: ParsedFinding, b: ParsedFinding): ParsedFinding {
  const least = (x: string | null, y: string | null) => (x === null ? y : y === null ? x : x < y ? x : y);
  const longer = (x: string | null, y: string | null) => {
    if (x === null || y === null) return x ?? y;
    const [n, m] = [[...x].length, [...y].length];
    return n > m || (n === m && x > y) ? x : y;
  };
  return {
    ...a,
    aliases: [...new Set([...a.aliases, ...b.aliases])],
    urls: [...new Set([...a.urls, ...b.urls])],
    description: longer(a.description, b.description),
    summary: least(a.summary, b.summary),
    dataSource: least(a.dataSource, b.dataSource),
    namespace: least(a.namespace, b.namespace),
  };
}

/**
 * Collapses findings onto the pairing upsert's conflict target.
 *
 * `INSERT ... ON CONFLICT (component_id, vulnerability_id)` is rejected outright by
 * Postgres when a single statement proposes that pair twice -- SQLSTATE 21000, "ON
 * CONFLICT DO UPDATE command cannot affect row a second time". It fails the whole
 * statement, so one duplicated pair costs the entire batch and with it the sweep.
 *
 * Grype never produced one: it reports a package/vulnerability match once. Xray reports per
 * *issue*, and one CVE is routinely carried by several issue records naming the same
 * component, so `toFindings` emits that pair more than once for an ordinary response. Every
 * sweep under Xray therefore aborted in `storeFindings`, leaving no component stamped and
 * the previous provider's findings standing -- which reads as "switching provider did
 * nothing" rather than as a failure, and is why this went unnoticed for a full day.
 *
 * Collapsed here rather than in the Xray mapper because the constraint being respected
 * belongs to this statement, and any provider is free to report a pair twice.
 */
/**
 * Why the sweep cannot run, phrased for the provider that is actually configured.
 *
 * The message an administrator reads is the whole diagnosis -- the sweep declines quietly
 * and this is the only account of it. Reporting a missing grype binary under Xray points
 * the reader at the filesystem when the real failure is an unreachable server.
 *
 * `attempts` is where every provider's availability check records why it failed, so the
 * specific reason travels with the summary instead of living only in a log line.
 */
export function unavailableMessage(scanner: string, availability: ScannerAvailability): string {
  if (scanner === "composite") {
    const reasons = availability.attempts.map((a) => a.reason).join(" ");
    return `No vulnerability scanner can run. ${reasons}`.trim();
  }
  const detail = availability.attempts[0]?.reason ?? null;
  const summary =
    scanner === "jfrog-xray" || scanner === "xray"
      ? `JFrog Xray at ${availability.path ?? "the configured URL"} could not be reached.`
      : "The grype binary is not available.";
  return detail ? `${summary} ${detail}` : summary;
}

export function collapsePairings(findings: readonly ParsedFinding[]): ParsedFinding[] {
  const byPair = new Map<string, ParsedFinding>();
  for (const finding of findings) {
    // A null byte cannot occur in either half, so no two distinct pairs can collide on
    // the joined key -- which a plain separator like ":" would allow.
    const key = `${finding.componentId}\u0000${finding.vulnerabilityId}`;
    const existing = byPair.get(key);
    if (!existing) byPair.set(key, finding);
    else {
      const kept = namesABetterFix(finding, existing) ? finding : existing;
      const severest = SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity] ? finding : existing;
      byPair.set(key, {
        ...kept,
        severity: severest.severity,
        cvssBaseScore: severest.cvssBaseScore ?? kept.cvssBaseScore,
        cvssVector: severest.cvssBaseScore === null ? kept.cvssVector : severest.cvssVector,
        knownExploited: finding.knownExploited || existing.knownExploited,
      });
    }
  }
  return [...byPair.values()];
}

/**
 * Whether `next` should displace `current` as the surviving copy of a pair.
 *
 * "Fixed in 2.15.0" is the actionable half of a finding, and two records of the same pair
 * can disagree about it: Xray states fixed versions per issue, and one issue may name them
 * where another does not. Keeping the copy that knows about a fix means which duplicate
 * happened to arrive last never silently removes the upgrade an administrator would act on.
 */
/** A finding straight from one scanner is its own only source. */
function sourceOf(f: ParsedFinding): FindingSourceDetail {
  return {
    scanner: f.source,
    advisoryId: f.vulnerabilityId,
    severity: f.severity,
    fixState: f.fixState,
    fixVersions: f.fixVersions,
    affectedRange: f.affectedRange,
  };
}

function namesABetterFix(next: ParsedFinding, current: ParsedFinding): boolean {
  if (next.fixVersions.length !== current.fixVersions.length) {
    return next.fixVersions.length > current.fixVersions.length;
  }
  return current.fixState === "unknown" && next.fixState !== "unknown";
}

export interface SweepProgress {
  batches: number;
  componentsScanned: number;
  findingsStored: number;
  /** Non-zero means grype attributed findings to ids we never submitted - see the parser. */
  unmapped: number;
}

export interface SweepOutcome extends SweepProgress {
  status: "completed" | "disabled" | "unavailable" | "no-database" | "already-running" | "failed";
  message: string;
  /** Components still awaiting a match when the sweep stopped. */
  remaining: number;
}

/** new: never checked. recheck: checked against something older. repository: packages no build has, last of all. */
type Pass = "new" | "recheck" | "repository";

/** What one batch matches against. */
interface Ready {
  watermark: Date;
  provider: string;
  version: string | null;
  /** No local scanner works, so a package can be stamped only once Xray has answered for it. */
  xrayAlone: boolean;
}

/**
 * The re-check's batches are sized by time: an upload waits for the scanner run already going,
 * a third or so of a batch, while each run also has to load its database again.
 */
const BATCH_TARGET_MS = 2 * 60 * 1000;
const FIRST_BATCH = 1_500;
const SMALLEST_BATCH = 500;

function chunk<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export class SweepService {
  /** Set by context.ts: the malware checks, after each batch of findings is stored. */
  private afterBatch: (() => Promise<void>) | null = null;

  setAfterBatch(hook: () => Promise<void>): void {
    this.afterBatch = hook;
  }

  /**
   * In-process guards, one per pass, each set before anything is awaited.
   *
   * The two passes claim different packages (never checked, and checked before), so they can run
   * at the same time, but two of the same kind would match the same packages twice. Across
   * replicas a duplicate is possible and harmless: every write below is an idempotent upsert
   * keyed on (component, advisory).
   */
  private newRunning = false;
  private newAgain = false;
  private recheckRunning = false;
  private lastFinishedAt: Date | null = null;
  /** Merging and storing, one at a time: the Xray lane stores answers for the same packages. */
  private storing: Promise<unknown> = Promise.resolve();
  /** Advisories that joined or left the KEV list and whose other builds were not recounted yet. */
  private readonly kevChanged = new Set<string>();

  constructor(
    private readonly deps: {
      db: Database;
      config: Config;
      scanner: VulnerabilityScanner;
      settings: SettingsService;
      logger: Logger;
      /** How long one batch of the re-check should take, so an upload waits only for part of it. */
      batchTargetMs?: number;
    },
  ) {}

  get isRunning(): boolean {
    return this.newRunning || this.recheckRunning;
  }

  get finishedAt(): Date | null {
    return this.lastFinishedAt;
  }

  /**
   * Everything a batch needs to agree on, or why nothing can run.
   *
   * Read again for every batch rather than once per sweep, so a database installed meanwhile is
   * used from the next batch on and what was checked against the old one simply waits its turn.
   */
  private async ready(): Promise<Ready | SweepOutcome> {
    const empty: SweepProgress = { batches: 0, componentsScanned: 0, findingsStored: 0, unmapped: 0 };
    if (!(await this.deps.settings.vulnScanningEnabled())) {
      return { ...empty, status: "disabled", message: "Vulnerability scanning is disabled.", remaining: 0 };
    }
    const availability = await this.deps.scanner.availability();
    if (!availability.available) {
      /*
        `attempts` is where every scanner's availability check records why it failed, so the
        specific reason travels with the message instead of being logged somewhere else.
      */
      return {
        ...empty,
        status: "unavailable",
        message: unavailableMessage(this.deps.scanner.name, availability),
        remaining: await this.pendingCount(null, null),
      };
    }
    const dbStatus = await this.deps.scanner.dbStatus();
    const watermark = await this.deps.scanner.watermark();
    // What assessed each component, stamped beside the watermark: `grype+trivy+osv`, or the one scanner's name.
    const provider = this.deps.scanner.name === "composite" ? (dbStatus.schemaVersion ?? "none") : this.deps.scanner.name;
    // Null means the scanner cannot say which data it matches against. Findings recorded against
    // an unknown data set could never be invalidated later, so nothing runs.
    if (!dbStatus.present || watermark === null) {
      return {
        ...empty,
        status: "no-database",
        message: dbStatus.error
          ? `The vulnerability database is not usable: ${dbStatus.error}`
          : "No vulnerability database is installed. Update it from the admin panel, or import an archive.",
        remaining: await this.pendingCount(null, provider),
      };
    }
    return {
      watermark,
      provider,
      version: availability.version,
      xrayAlone: (await this.deps.scanner.xrayAlone?.()) ?? false,
    };
  }

  /**
   * Checks packages nothing has checked yet, which is what an upload brings, and publishes the
   * figures of builds that were waiting for them.
   *
   * Runs beside a re-check of the estate and goes first at every scanner, so an upload has its
   * findings in the time its own packages take plus the one scanner run already going. A request
   * made meanwhile runs once more afterwards, for whatever arrived since.
   */
  async sweepNew(reason: string): Promise<SweepOutcome> {
    if (this.newRunning) {
      this.newAgain = true;
      return this.busy();
    }
    this.newRunning = true;
    try {
      await takenOverByBuilds(this.deps.db);
      let outcome: SweepOutcome;
      do {
        this.newAgain = false;
        outcome = await this.pass("new", reason, Number.POSITIVE_INFINITY);
        // A scanner that failed now sits out, so the others can answer without it at once
        // instead of leaving the upload unchecked until the next heartbeat.
        for (let retry = 0; outcome.status === "failed" && retry < 3; retry++) {
          outcome = await this.pass("new", reason, Number.POSITIVE_INFINITY);
        }
      } while (this.newAgain);
      return outcome;
    } finally {
      this.newRunning = false;
    }
  }

  /**
   * Brings the component set up to date: new packages first, then everything checked against
   * something older, then packages only repositories have, in batches, until nothing is pending.
   *
   * `maxBatches` bounds the re-check of one invocation; the scheduler picks up whatever is left.
   * Returning a status rather than throwing is deliberate: every caller is a background trigger
   * that must not fail because scanning happens to be off.
   */
  async sweep(options: { maxBatches?: number; reason: string } = { reason: "manual" }): Promise<SweepOutcome> {
    if (this.recheckRunning) return this.busy();
    this.recheckRunning = true;
    try {
      const fresh = await this.sweepNew(options.reason);
      if (fresh.status !== "completed" && fresh.status !== "already-running") return fresh;
      const outcome = await this.pass("recheck", options.reason, options.maxBatches ?? Number.POSITIVE_INFINITY);
      if (outcome.status === "completed" && outcome.remaining === 0) await this.pass("repository", options.reason, options.maxBatches ?? Number.POSITIVE_INFINITY);
      return {
        ...outcome,
        batches: outcome.batches + fresh.batches,
        componentsScanned: outcome.componentsScanned + fresh.componentsScanned,
        findingsStored: outcome.findingsStored + fresh.findingsStored,
        unmapped: outcome.unmapped + fresh.unmapped,
      };
    } finally {
      this.recheckRunning = false;
    }
  }

  private busy(): SweepOutcome {
    return { batches: 0, componentsScanned: 0, findingsStored: 0, unmapped: 0, status: "already-running", message: "A sweep is already running.", remaining: 0 };
  }

  private async pass(kind: Pass, reason: string, maxBatches: number): Promise<SweepOutcome> {
    const progress: SweepProgress = { batches: 0, componentsScanned: 0, findingsStored: 0, unmapped: 0 };
    let state: Ready | SweepOutcome;
    let last: Ready | null = null;
    const largest = this.deps.config.GRYPE_BATCH_SIZE;
    let size = Math.min(kind === "repository" ? SMALLEST_BATCH : FIRST_BATCH, largest);
    try {
      for (;;) {
        state = await this.ready();
        if ("status" in state) return { ...state, ...progress };
        last = state;
        if (progress.batches >= maxBatches) break;
        const packages = await this.claimBatch(kind, state, size);
        if (packages.length === 0) break;

        const started = Date.now();
        const stored = await this.checkAndStore(packages, state, kind);
        progress.batches++;
        progress.unmapped += stored.unmapped;
        progress.componentsScanned += packages.length;
        progress.findingsStored += stored.findings;
        // Packages nobody could answer for would be claimed again for ever.
        if (stored.submitted === 0) break;

        const target = this.deps.batchTargetMs ?? BATCH_TARGET_MS;
        const fits = (packages.length * target) / Math.max(1, Date.now() - started);
        // An upload waits for the run already going: the runs nobody waits for stay small.
        if (kind !== "repository") size = Math.round(Math.min(largest, Math.max(Math.min(SMALLEST_BATCH, largest), Math.min(size * 2, fits))));
      }

      /*
        Figures are recomputed once at the end rather than per batch, which is one pass over the
        estate instead of dozens. After new packages, only for builds that have none yet.
      */
      if (kind === "new") {
        await this.refreshScanSummaries(last.version, { waiting: true });
        await this.recountKevChanges(last.version);
      } else if (kind === "recheck" && progress.batches > 0) await this.refreshScanSummaries(last.version);

      const remaining = await this.pendingCount(last.watermark, last.provider);
      if (kind === "recheck") this.lastFinishedAt = new Date();
      if (progress.batches > 0) {
        this.deps.logger.info(
          { ...progress, kind, remaining, reason, dbBuiltAt: last.watermark.toISOString() },
          "vulnerability sweep finished",
        );
      }
      return {
        ...progress,
        status: "completed",
        message:
          remaining === 0
            ? `Matched ${progress.componentsScanned} packages against the database.`
            : `Matched ${progress.componentsScanned} packages; ${remaining} still pending.`,
        remaining,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.deps.logger.warn({ err, ...progress, kind, reason }, "vulnerability sweep failed");
      return {
        ...progress,
        status: "failed",
        message,
        remaining: await this.pendingCount(last?.watermark ?? null, last?.provider ?? null).catch(() => 0),
      };
    }
  }

  private async checkAndStore(
    packages: ScannablePackage[],
    state: Ready,
    kind: Pass,
  ): Promise<{ submitted: number; findings: number; unmapped: number }> {
    const { scanner } = this.deps;
    // The slow part, outside the lock: the answers go into the store as they arrive.
    const result = scanner.ask ? await scanner.ask(packages, kind === "new" ? "new" : "recheck") : await scanner.match(packages);
    if (result.unmappedFindings > 0) {
      // Loud, because this is the failure that would quietly understate every count.
      this.deps.logger.warn(
        { unmapped: result.unmappedFindings, batch: packages.length },
        "scanners reported findings that could not be tied to a package in the batch (see the scanner warnings above)",
      );
    }
    const ids = result.submittedComponentIds;
    const findings = await this.exclusively(async () => {
      const merged = scanner.merge ? await scanner.merge(ids) : result.findings;
      await this.storeFindings(ids, merged);
      await this.markScanned(ids, result.dbBuiltAt ?? state.watermark, state.provider);
      return merged;
    });
    // Malware among the findings moves to Malicious Packages before anything is counted.
    if (this.afterBatch) await this.afterBatch();
    return { submitted: ids.length, findings: findings.length, unmapped: result.unmappedFindings };
  }

  /**
   * Puts Xray's new answers together with what the local scanners said, for packages those have
   * already checked. The others get Xray's answer with their first check. The date a package was
   * checked is the local scanners' and stays, except when Xray works alone.
   */
  async storeXrayAnswers(componentIds: readonly number[]): Promise<void> {
    const { scanner } = this.deps;
    if (componentIds.length === 0 || !scanner.merge) return;
    if ((await scanner.xrayAlone?.()) ?? false) {
      const state = await this.ready();
      if ("status" in state) return;
      await this.exclusively(async () => {
        await this.storeFindings(componentIds, await scanner.merge!(componentIds));
        await this.markScanned(componentIds, state.watermark, state.provider);
      });
      if (this.afterBatch) await this.afterBatch();
      await this.refreshScanSummaries(state.version, { waiting: true });
    } else {
      const ids = await this.exclusively(async () => {
        const rows = await this.deps.db.execute<Row<{ id: number | string }>>(sql`
          SELECT c.id FROM component c
          WHERE c.id = ANY(${sql.param([...componentIds])}::bigint[]) AND c.vuln_scanned_at IS NOT NULL
            AND EXISTS (SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id AND r.scanner <> 'xray')
        `);
        const checked = rowsOf(rows).map((r) => Number(r.id));
        if (checked.length > 0) await this.storeFindings(checked, await scanner.merge!(checked));
        return checked;
      });
      if (ids.length === 0) return;
      if (this.afterBatch) await this.afterBatch();
    }
    const { version } = await scanner.availability();
    await this.refreshScanSummaries(version, { holding: componentIds });
    await this.recountKevChanges(version);
  }

  /**
   * KEV is a fact about the vulnerability, so one package's answer can change it for every build
   * holding the vulnerability. Those are recounted; nothing else crosses from one project to another.
   */
  private async recountKevChanges(version: string | null): Promise<void> {
    if (this.kevChanged.size === 0) return;
    const advisories = [...this.kevChanged];
    await this.refreshScanSummaries(version, { advisories });
    for (const id of advisories) this.kevChanged.delete(id);
  }

  private async exclusively<T>(work: () => Promise<T>): Promise<T> {
    const turn = this.storing.then(work, work);
    this.storing = turn.catch(() => undefined);
    return turn;
  }

  // -------------------------------------------------------------------------
  // Work claiming
  // -------------------------------------------------------------------------

  /**
   * The pending predicate, in one place.
   *
   * Shared by the claim query and the pending count so the number an administrator
   * sees is the same set the sweep will actually process - two hand-written variants
   * of this expression would eventually disagree.
   */
  /**
   * What still needs assessing, as an expression rather than a queue.
   *
   * Three terms, and the third is what makes changing the vulnerability database safe:
   *
   *   never assessed            a new package, or the first sweep after enabling scanning
   *   assessed by someone else  the active provider changed, so the finding was produced
   *                             by a database that is no longer the authority here
   *   assessed against older    a newer Grype build, or a new Xray assessment epoch
   *
   * The provider term means switching between Grype and Xray re-queues the estate on its
   * own -- nothing to migrate, nothing to wipe, and switching back undoes it. The
   * alternative was blending two databases that identify the same advisory differently.
   */
  /** `provider` null counts every component not assessed against `watermark`, whoever assessed it. */
  private pendingPredicate(watermark: Date | null, provider: string | null) {
    const wrongProvider = provider === null ? sql`FALSE` : sql`c.vuln_provider IS DISTINCT FROM ${provider}`;

    if (watermark === null) {
      return sql`(c.vuln_scanned_at IS NULL OR c.vuln_db_built_at IS NULL OR ${wrongProvider})`;
    }
    return sql`(
      c.vuln_scanned_at IS NULL
      OR c.vuln_db_built_at IS NULL
      OR ${wrongProvider}
      OR c.vuln_db_built_at < ${watermark.toISOString()}::timestamptz
    )`;
  }

  private async pendingCount(watermark: Date | null, provider: string | null): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ pending: number | string }>>(sql`
      SELECT count(*)::int AS pending FROM component c WHERE ${this.pendingPredicate(watermark, provider)} AND ${ofBuilds(sql`c.id`)}
    `);
    return Number(rowsOf(rows)[0]?.pending ?? 0);
  }

  /**
   * Takes the next batch of components needing a match.
   *
   * `FOR UPDATE SKIP LOCKED` so concurrent workers partition the set rather than
   * fighting over the same rows.
   *
   * New packages: the latest upload's first. A re-check: the longest unchecked first, so a
   * database that arrives half-way does not send the walk back to its beginning.
   *
   * Packages in some project's current build come first, then the rest (packages only older
   * builds still hold). After a database update re-queues the estate, what people look at is
   * up to date long before the sweep reaches 100%.
   *
   * Packages only repositories have are a pass of their own, after all of these.
   *
   * Only `kind`-agnostic: OS and runtime packages are matched too. They are reported
   * separately from application dependencies everywhere, but they are genuinely
   * vulnerable and excluding them from matching would make the base-image figure
   * impossible to produce at all.
   */
  private async claimBatch(
    kind: Pass,
    { watermark, provider, xrayAlone }: Ready,
    limit: number,
  ): Promise<ScannablePackage[]> {
    type ClaimRow = {
      id: number | string;
      name: string;
      version: string | null;
      purl: string | null;
      ecosystem: string;
      cpe: string | null;
      recheck: boolean;
    };
    const inCurrentBuild = sql`EXISTS (
      SELECT 1 FROM scan_component sc
      JOIN project_instance a ON a.latest_scan_id = sc.scan_id AND a.id = sc.instance_id
      WHERE sc.component_id = c.id
    )`;
    const wanted =
      kind === "new"
        ? sql`c.vuln_scanned_at IS NULL AND ${ofBuilds(sql`c.id`)}`
        : kind === "recheck"
          ? sql`c.vuln_scanned_at IS NOT NULL AND ${this.pendingPredicate(watermark, provider)} AND ${ofBuilds(sql`c.id`)}`
          : sql`${this.pendingPredicate(watermark, provider)} AND ${onlyInRepositories(sql`c.id`)} AND ${inARepository(sql`c.id`)}`;
    const answered = xrayAlone
      ? sql`AND EXISTS (SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id AND r.scanner = 'xray')`
      : sql``;
    const claim = async (current: boolean, n: number) =>
      rowsOf(
        await this.deps.db.execute<Row<ClaimRow>>(sql`
          SELECT c.id, c.name, c.version, c.purl, c.ecosystem, c.cpe, (c.vuln_scanned_at IS NULL) AS recheck
          FROM component c
          WHERE ${wanted} ${answered}
            AND ${current ? inCurrentBuild : sql`NOT ${inCurrentBuild}`}
          ORDER BY ${kind === "new" ? sql`c.id DESC` : sql`c.vuln_scanned_at, c.id`}
          LIMIT ${n}
          FOR UPDATE SKIP LOCKED
        `),
      );

    const rows = kind === "repository" ? [] : await claim(true, limit);
    if (rows.length < limit) rows.push(...(await claim(false, limit - rows.length)));

    return rows.map((row) => ({
      componentId: Number(row.id),
      name: row.name,
      version: row.version,
      purl: row.purl,
      ecosystem: row.ecosystem,
      cpe: row.cpe,
      recheckAll: row.recheck === true,
    }));
  }

  // -------------------------------------------------------------------------
  // Storing results
  // -------------------------------------------------------------------------

  /**
   * Upserts advisories and the pairings that reference them.
   *
   * Advisory rows are written first because `component_vulnerability` has a foreign
   * key to them. Both writes are upserts keyed on natural identity, which is what
   * makes the whole sweep safely repeatable - re-running it against the same database
   * produces no change rather than duplicate findings.
   */
  private async storeFindings(componentIds: readonly number[], findings: readonly ParsedFinding[]): Promise<void> {
    if (componentIds.length === 0) return;
    const clock = await this.deps.db.execute<Row<{ at: string }>>(sql`SELECT clock_timestamp()::text AS at`);
    const startedAt = rowsOf(clock)[0]!.at;

    /*
     * One advisory can affect many packages in a batch, so the same id arrives
     * repeatedly. Collapsing first keeps the upsert proportional to distinct
     * advisories rather than to findings - a batch of 5,000 packages routinely
     * carries thousands of findings across a few hundred advisories.
     */
    const advisories = new Map<string, ParsedFinding>();
    for (const finding of findings) {
      const existing = advisories.get(finding.vulnerabilityId);
      advisories.set(finding.vulnerabilityId, existing ? sharedFacts(existing, finding) : finding);
    }

    for (const batch of chunk([...advisories.values()], VULN_UPSERT_CHUNK)) {
      const values = batch.map(
        (f) => sql`(
          ${f.vulnerabilityId},
          ${f.severity},
          ${f.cvssBaseScore},
          ${f.cvssVector},
          ${f.epssScore},
          ${f.epssPercentile},
          ${f.knownExploited},
          ${f.description},
          ${f.summary},
          ${sql.param(f.cwes)}::text[],
          ${f.dataSource},
          ${f.namespace},
          ${sql.param(f.aliases)}::text[],
          ${sql.param(f.urls)}::text[]
        )`,
      );

      await this.deps.db.execute(sql`
        INSERT INTO vulnerability (
          id, severity, cvss_base_score, cvss_vector, epss_score, epss_percentile,
          known_exploited, description, summary, cwes, data_source, namespace, aliases, urls
        )
        VALUES ${sql.join(values, sql`, `)}
        /*
          Nothing here may depend on who is stored last: this row is shared by every package. What
          can go down again (severity, KEV, scores, CWEs) is left to refreshAdvisories below. LEAST
          ignores a missing value, so a known one is never lost.
        */
        ON CONFLICT (id) DO UPDATE SET
          description = CASE
            WHEN vulnerability.description IS NULL
              OR (length(EXCLUDED.description), EXCLUDED.description COLLATE "C") > (length(vulnerability.description), vulnerability.description COLLATE "C")
            THEN EXCLUDED.description ELSE vulnerability.description END,
          summary = LEAST(vulnerability.summary, EXCLUDED.summary),
          data_source = LEAST(vulnerability.data_source, EXCLUDED.data_source),
          namespace = LEAST(vulnerability.namespace, EXCLUDED.namespace),
          /*
           * Union rather than replace: different matches of the same advisory can each
           * know a different subset of its CVE ids, and dropping the ones this match did
           * not mention would break CVE search intermittently.
           *
           * COALESCE is load-bearing. array_agg over an empty set returns NULL, not an
           * empty array, so an advisory with no aliases at all violated the NOT NULL
           * constraint. That is not a rare case: OS advisories are reported with the CVE
           * as the primary id and therefore carry no aliases, so this broke every
           * estate containing deb, rpm or apk packages - which is nearly all of them.
           */
          aliases = COALESCE((
            SELECT array_agg(DISTINCT a ORDER BY a)
            FROM unnest(vulnerability.aliases || EXCLUDED.aliases) AS a
          ), '{}'::text[]),
          urls = COALESCE((
            SELECT array_agg(DISTINCT u ORDER BY u)
            FROM unnest(vulnerability.urls || EXCLUDED.urls) AS u
          ), '{}'::text[]),
          updated_at = now()
      `);
    }

    // The switch is read here, in the turn that stores: answers for its old position cannot come after it.
    const sources = await readFixSources(this.deps.db, this.deps.settings, findings.flatMap((f) => f.fixInput?.advisories ?? []), findings.map((f) => f.fixInput?.purl ?? null));
    for (const batch of chunk(collapsePairings(findings), FINDING_UPSERT_CHUNK)) {
      const values = batch.map((f) => {
        const fix = f.fixInput
          ? fixColumns(f.fixInput, sources)
          : { state: f.fixState, versions: f.fixVersions, baseState: null, baseVersions: null, textVersion: null, advisoryIds: null, decision: { answer: null, boundaries: null, ranges: null, details: null } };
        return sql`(
          ${f.componentId},
          ${f.vulnerabilityId},
          ${fix.state},
          ${sql.param(fix.versions)}::text[],
          ${fix.baseState},
          ${textArray(fix.baseVersions)},
          ${fix.textVersion},
          ${textArray(fix.advisoryIds)},
          ${sql.join(decisionValues(fix.decision), sql`, `)},
          ${f.matchType},
          ${sql.param(f.foundBy ?? [f.source])}::text[],
          ${JSON.stringify(f.sources ?? [sourceOf(f)])}::jsonb,
          ${f.severity},
          ${f.cvssBaseScore}::double precision,
          ${f.cvssVector},
          ${f.knownExploited}::boolean,
          ${f.epssScore}::double precision,
          ${f.epssPercentile}::double precision,
          ${sql.param(f.cwes)}::text[]
        )`;
      });

      await this.deps.db.execute(sql`
        INSERT INTO component_vulnerability (
          component_id, vulnerability_id, fix_state, fix_versions,
          base_fix_state, base_fix_versions, text_fix_version, advisory_ids, fix_answer, fix_details, fix_boundaries, fix_ranges, match_type, found_by, source_details,
          severity, cvss_base_score, cvss_vector, known_exploited, epss_score, epss_percentile, cwes
        )
        VALUES ${sql.join(values, sql`, `)}
        ON CONFLICT (component_id, vulnerability_id) DO UPDATE SET
          fix_state = EXCLUDED.fix_state,
          fix_versions = EXCLUDED.fix_versions,
          base_fix_state = EXCLUDED.base_fix_state,
          base_fix_versions = EXCLUDED.base_fix_versions,
          text_fix_version = EXCLUDED.text_fix_version,
          advisory_ids = EXCLUDED.advisory_ids,
          fix_answer = EXCLUDED.fix_answer,
          fix_details = EXCLUDED.fix_details,
          fix_boundaries = EXCLUDED.fix_boundaries,
          fix_ranges = EXCLUDED.fix_ranges,
          match_type = EXCLUDED.match_type,
          found_by = EXCLUDED.found_by,
          source_details = EXCLUDED.source_details,
          severity = EXCLUDED.severity,
          cvss_base_score = EXCLUDED.cvss_base_score,
          cvss_vector = EXCLUDED.cvss_vector,
          known_exploited = EXCLUDED.known_exploited,
          epss_score = EXCLUDED.epss_score,
          epss_percentile = EXCLUDED.epss_percentile,
          cwes = EXCLUDED.cwes,
          last_confirmed_at = now()
      `);
    }

    /*
      What the scanners no longer report goes. Advisories get withdrawn and matching rules get
      corrected; without this a retracted finding would stay for ever. Everything still reported
      was confirmed just now, so what is older than the start of this store is gone.
    */
    const gone = await this.deps.db.execute<Row<{ id: string }>>(sql`
      DELETE FROM component_vulnerability cv
      WHERE cv.component_id = ANY(${sql.param([...componentIds])}::bigint[])
        AND cv.last_confirmed_at < ${startedAt}::timestamptz
      RETURNING cv.vulnerability_id AS id
    `);
    await this.refreshAdvisories([...new Set([...advisories.keys(), ...rowsOf(gone).map((r) => r.id)])]);
  }

  /**
   * Works out what is shared about an advisory from all its current findings, by fixed rules, so
   * the same answers give the same row whatever order they were stored in.
   *
   * Severity, CVSS and EPSS are the highest. KEV holds while any finding says so: only Grype
   * reports it, and an answer from another scanner says nothing about it. The description is the
   * longest any scanner has, the title the first in scanner order. An advisory nobody reports any
   * more keeps what was known, except KEV.
   *
   * Findings of packages only repositories have count only when no build has the advisory: a
   * repository never changes what projects show.
   */
  private async refreshAdvisories(ids: readonly string[]): Promise<void> {
    for (const batch of chunk(ids, ADVISORY_REFRESH_CHUNK)) {
      const wanted = sql`${sql.param([...batch])}::text[]`;
      const rows = await this.deps.db.execute<Row<{ id: string; kev_changed: boolean }>>(sql`
        WITH before AS (
          SELECT id, known_exploited FROM vulnerability WHERE id = ANY(${wanted})
        ),
        finding AS (
          SELECT f.* FROM component_vulnerability f
           WHERE f.vulnerability_id = ANY(${wanted})
             AND (${ofBuilds(sql`f.component_id`)} OR NOT EXISTS (
               SELECT 1 FROM component_vulnerability o WHERE o.vulnerability_id = f.vulnerability_id AND ${ofBuilds(sql`o.component_id`)}))
        ),
        facts AS (
          SELECT cv.vulnerability_id AS id,
                 ${highestSeverity(sql`cv.severity`)} AS severity,
                 ${highestCvss("cvss_base_score")} AS cvss_base_score,
                 ${highestCvss("cvss_vector")} AS cvss_vector,
                 max(cv.epss_score) AS epss_score,
                 (array_agg(cv.epss_percentile ORDER BY cv.epss_score DESC NULLS LAST, cv.epss_percentile DESC NULLS LAST))[1] AS epss_percentile,
                 bool_or(cv.known_exploited) AS known_exploited
          FROM finding cv
          GROUP BY cv.vulnerability_id
        ),
        weaknesses AS (
          SELECT cv.vulnerability_id AS id, array_agg(DISTINCT w ORDER BY w) AS cwes
          FROM finding cv CROSS JOIN LATERAL unnest(cv.cwes) AS w
          GROUP BY cv.vulnerability_id
        ),
        said AS (
          SELECT DISTINCT cv.vulnerability_id AS id, s->>'scanner' AS scanner, s->>'advisoryId' AS advisory_id
          FROM finding cv CROSS JOIN LATERAL jsonb_array_elements(cv.source_details) AS s
        ),
        texts AS (
          SELECT said.id,
                 (array_agg(t.description ORDER BY length(t.description) DESC, t.description COLLATE "C" DESC)
                    FILTER (WHERE t.description IS NOT NULL))[1] AS description,
                 (array_agg(t.summary ORDER BY array_position(${sql.param([...vulnScanners])}::text[], t.scanner), t.vulnerability_id, t.summary)
                    FILTER (WHERE t.summary IS NOT NULL))[1] AS summary
          FROM said JOIN scanner_advisory_text t ON t.scanner = said.scanner AND t.vulnerability_id = said.advisory_id
          GROUP BY said.id
        ),
        next AS (
          SELECT v.id, b.known_exploited AS was_exploited,
                 coalesce(f.severity, v.severity) AS severity,
                 CASE WHEN f.id IS NULL THEN v.cvss_base_score ELSE f.cvss_base_score END AS cvss_base_score,
                 CASE WHEN f.id IS NULL THEN v.cvss_vector ELSE f.cvss_vector END AS cvss_vector,
                 CASE WHEN f.epss_score IS NULL THEN v.epss_score ELSE f.epss_score END AS epss_score,
                 CASE WHEN f.epss_score IS NULL THEN v.epss_percentile ELSE f.epss_percentile END AS epss_percentile,
                 coalesce(f.known_exploited, false) AS known_exploited,
                 CASE WHEN f.id IS NULL THEN v.cwes ELSE coalesce(w.cwes, '{}'::text[]) END AS cwes,
                 coalesce(t.description, v.description) AS description,
                 nullif(coalesce(t.summary, v.summary), coalesce(t.description, v.description)) AS summary
          FROM vulnerability v
          JOIN before b ON b.id = v.id
          LEFT JOIN facts f ON f.id = v.id
          LEFT JOIN weaknesses w ON w.id = v.id
          LEFT JOIN texts t ON t.id = v.id
        )
        UPDATE vulnerability v SET
          severity = n.severity, cvss_base_score = n.cvss_base_score, cvss_vector = n.cvss_vector,
          epss_score = n.epss_score, epss_percentile = n.epss_percentile, known_exploited = n.known_exploited,
          cwes = n.cwes, description = n.description, summary = n.summary, updated_at = now()
        FROM next n
        WHERE n.id = v.id
          AND (v.severity, v.cvss_base_score, v.cvss_vector, v.epss_score, v.epss_percentile, v.known_exploited, v.cwes, v.description, v.summary)
            IS DISTINCT FROM
              (n.severity, n.cvss_base_score, n.cvss_vector, n.epss_score, n.epss_percentile, n.known_exploited, n.cwes, n.description, n.summary)
        RETURNING v.id, (n.was_exploited <> v.known_exploited) AS kev_changed
      `);
      for (const r of rowsOf(rows)) if (r.kev_changed) this.kevChanged.add(r.id);
    }
  }

  /** Marks a batch matched. */
  private async markScanned(
    componentIds: readonly number[],
    dbBuiltAt: Date,
    provider: string,
  ): Promise<void> {
    if (componentIds.length === 0) return;
    const ids = sql`${sql.param(componentIds)}::bigint[]`;
    const stamp = dbBuiltAt.toISOString();

    /*
      The provider is stamped in the same statement as the watermark, so a component can
      never be recorded as assessed without recording what assessed it. Two statements would
      leave a window where a crash produces rows that look current and belong to nobody.
    */
    await this.deps.db.execute(sql`
      UPDATE component
      SET vuln_scanned_at = now(),
          vuln_db_built_at = ${stamp}::timestamptz,
          vuln_provider = ${provider}
      WHERE id = ANY(${ids})
    `);
  }

  // -------------------------------------------------------------------------
  // Per-scan snapshots
  // -------------------------------------------------------------------------

  /**
   * Recomputes the per-scan severity snapshot for every scan whose components are now
   * fully matched.
   *
   * Two jobs, as documented on `scan_vuln_summary`: it is the exposure trend, and it
   * is the pre-aggregation that makes "Top 10 vulnerable projects" read one row
   * per project instead of joining millions of `scan_component` rows.
   *
   * Suppressed findings are excluded here rather than at read time, so every ranking,
   * dashboard tile and report figure derives from one consistent definition of what
   * counts. A suppression added later is picked up by the next sweep.
   */
  private async refreshScanSummaries(
    grypeVersion: string | null,
    only: { waiting?: true; holding?: readonly number[]; advisories?: readonly string[] } = {},
  ): Promise<void> {
    const which = only.waiting
      ? sql`WHERE s.vuln_status <> 'scanned'`
      : only.holding
        ? sql`WHERE EXISTS (
            SELECT 1 FROM scan_component x WHERE x.scan_id = s.id AND x.component_id = ANY(${sql.param([...only.holding])}::bigint[])
          )`
        : only.advisories
          ? sql`WHERE s.id IN (
              SELECT x.scan_id FROM component_vulnerability y JOIN scan_component x ON x.component_id = y.component_id
              WHERE y.vulnerability_id = ANY(${sql.param([...only.advisories])}::text[])
            )`
          : sql``;

    await this.deps.db.execute(sql`
      WITH
      -- Scans whose every component has been matched, whichever database build answered: while
      -- the estate is re-checked, a package has its previous answer until the new one arrives.
      -- A scan holding a package nothing has checked yet is skipped rather than summarised,
      -- because half a scan's findings reads as a real improvement in exposure.
      ready AS (
        SELECT s.id AS scan_id, s.instance_id, min(c.vuln_db_built_at) AS db_built_at
        FROM scan s
        LEFT JOIN scan_component sc ON sc.scan_id = s.id
        LEFT JOIN component c ON c.id = sc.component_id
        ${which}
        GROUP BY s.id, s.instance_id
        HAVING bool_and(sc.component_id IS NULL OR (c.vuln_scanned_at IS NOT NULL AND c.vuln_db_built_at IS NOT NULL))
      ),
      -- Findings per ready scan, with the app/base-image split and suppressions
      -- removed. The app/base-image side comes from scope.ts, which keys on ecosystem
      -- rather than kind: individual deb and apk packages are stored as libraries, so
      -- splitting on kind would file the entire base image as application dependencies.
      findings AS (
        SELECT
          r.scan_id,
          r.instance_id,
          ${SCOPE_GROUP_EXPR} AS scope_group,
          c.id AS component_id,
          v.id AS vulnerability_id,
          cv.severity,
          v.known_exploited,
          cv.fix_state
        FROM ready r
        JOIN scan_component sc ON sc.scan_id = r.scan_id
        JOIN component c ON c.id = sc.component_id
        JOIN component_vulnerability cv ON cv.component_id = c.id
        JOIN vulnerability v ON v.id = cv.vulnerability_id
        WHERE NOT EXISTS (
          SELECT 1 FROM vulnerability_suppression sup
          WHERE sup.vulnerability_id = v.id
            AND (sup.expires_at IS NULL OR sup.expires_at > now())
            AND (sup.component_id IS NULL OR sup.component_id = c.id)
            AND (sup.project_id IS NULL OR sup.project_id = (SELECT project_id FROM project_instance WHERE id = r.instance_id))
        )
          -- Malware is counted under Malicious Packages, not here.
          AND NOT ${isMalwareFinding(sql`c.id`, sql`v.id`)}
      ),
      agg AS (
        SELECT
          r.scan_id,
          r.instance_id,
          r.db_built_at,
          count(*) FILTER (WHERE f.scope_group = 'app')::int AS app_findings,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'critical')::int AS app_critical,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'high')::int AS app_high,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'medium')::int AS app_medium,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'low')::int AS app_low,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'negligible')::int AS app_negligible,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.severity = 'unknown')::int AS app_unknown,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.fix_state = 'fixed')::int AS app_fixable,
          count(*) FILTER (WHERE f.scope_group = 'app' AND f.known_exploited)::int AS app_kev,
          count(DISTINCT f.component_id) FILTER (WHERE f.scope_group = 'app')::int AS app_packages,
          count(*) FILTER (WHERE f.scope_group = 'os')::int AS os_findings,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'critical')::int AS os_critical,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'high')::int AS os_high,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'medium')::int AS os_medium,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'low')::int AS os_low,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'negligible')::int AS os_negligible,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.severity = 'unknown')::int AS os_unknown,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.fix_state = 'fixed')::int AS os_fixable,
          count(*) FILTER (WHERE f.scope_group = 'os' AND f.known_exploited)::int AS os_kev,
          count(DISTINCT f.component_id) FILTER (WHERE f.scope_group = 'os')::int AS os_packages
        FROM ready r
        LEFT JOIN findings f ON f.scan_id = r.scan_id
        GROUP BY r.scan_id, r.instance_id, r.db_built_at
      )
      INSERT INTO scan_vuln_summary (
        scan_id, instance_id, computed_at, db_built_at, grype_version,
        app_findings, app_critical, app_high, app_fixable, app_known_exploited, app_affected_packages,
        os_findings, os_critical, os_high, os_affected_packages, os_fixable, os_known_exploited, counts
      )
      SELECT
        agg.scan_id, agg.instance_id, now(), agg.db_built_at, ${grypeVersion},
        agg.app_findings, agg.app_critical, agg.app_high, agg.app_fixable, agg.app_kev, agg.app_packages,
        agg.os_findings, agg.os_critical, agg.os_high, agg.os_packages, agg.os_fixable, agg.os_kev,
        jsonb_build_object(
          'app', jsonb_build_object(
            'critical', agg.app_critical, 'high', agg.app_high, 'medium', agg.app_medium,
            'low', agg.app_low, 'negligible', agg.app_negligible, 'unknown', agg.app_unknown
          ),
          'os', jsonb_build_object(
            'critical', agg.os_critical, 'high', agg.os_high, 'medium', agg.os_medium,
            'low', agg.os_low, 'negligible', agg.os_negligible, 'unknown', agg.os_unknown
          )
        )
      FROM agg
      ON CONFLICT (scan_id) DO UPDATE SET
        computed_at = EXCLUDED.computed_at,
        db_built_at = EXCLUDED.db_built_at,
        grype_version = coalesce(EXCLUDED.grype_version, scan_vuln_summary.grype_version),
        app_findings = EXCLUDED.app_findings,
        app_critical = EXCLUDED.app_critical,
        app_high = EXCLUDED.app_high,
        app_fixable = EXCLUDED.app_fixable,
        app_known_exploited = EXCLUDED.app_known_exploited,
        app_affected_packages = EXCLUDED.app_affected_packages,
        os_findings = EXCLUDED.os_findings,
        os_critical = EXCLUDED.os_critical,
        os_high = EXCLUDED.os_high,
        os_affected_packages = EXCLUDED.os_affected_packages,
        os_fixable = EXCLUDED.os_fixable,
        os_known_exploited = EXCLUDED.os_known_exploited,
        counts = EXCLUDED.counts
    `);

    // Only now is a scan genuinely "scanned": its components are matched and its
    // snapshot is published. Setting this earlier would let the UI claim a build had
    // been assessed while its figures were still being computed.
    await this.deps.db.execute(sql`
      UPDATE scan s
      SET vuln_status = 'scanned'
      WHERE s.vuln_status <> 'scanned'
        AND EXISTS (SELECT 1 FROM scan_vuln_summary vs WHERE vs.scan_id = s.id)
    `);
  }

  /**
   * Recomputes snapshots after a suppression changes.
   *
   * Suppressions are applied when snapshots are built, so adding or removing one has
   * to rebuild them or the dashboards would keep reporting a risk that has just been
   * accepted. Cheap: no matching is involved, only the aggregate.
   */
  async refreshAfterSuppressionChange(): Promise<void> {
    await this.refreshFigures();
  }

  /**
   * Recounts every build once after an upgrade that corrected stored findings. The migration leaves
   * a mark, removed only when the count is done, so one cut short starts again. Builds' frozen
   * figures (`superseded_counts`) are not touched.
   */
  async recountAfterUpgrade(): Promise<boolean> {
    const asked = await this.deps.db.execute<Row<{ key: string }>>(sql`SELECT key FROM setting WHERE key = ${RECOUNT_MARK}`);
    if (rowsOf(asked).length === 0) return false;
    const availability = await this.deps.scanner.availability().catch(() => null);
    await this.refreshScanSummaries(availability?.version ?? null);
    await this.deps.db.execute(sql`DELETE FROM setting WHERE key = ${RECOUNT_MARK}`);
    this.deps.logger.info({}, "every build recounted after the upgrade");
    return true;
  }

  /** Answers changed, and the stored counts do not follow yet. */
  private recounting = 0;
  get workingOutFixes(): boolean {
    return this.workingOut || this.recounting > 0;
  }
  private workingOut = false;

  /**
   * Works the stored fixes out again after a switch or the list of malicious packages changed, when
   * the settings ask for it (`askForFixes`), and those about CVE records that a load changed. In small batches, each in the turn that scans store
   * their answers in, so neither can put back what the other just replaced.
   */
  async workOutFixes(): Promise<number> {
    if (this.workingOut) return 0;
    this.workingOut = true;
    let changed = 0;
    try {
      for (;;) {
        const asked = rowsOf(await this.deps.db.execute<Row<{ value: string }>>(sql`SELECT value::text AS value FROM setting WHERE key = ${FIXES_MARK}`))[0];
        // Read first: a load that ends meanwhile gives its records a higher number, and they stay.
        const load = await changedRecords(this.deps.db);
        const lists = await changedLists(this.deps.db);
        if (!asked && load === null && lists.length === 0) break;
        let after: Parameters<typeof workOutPage>[2] = null;
        do {
          const from = after;
          const page: Awaited<ReturnType<typeof workOutPage>> = await this.exclusively(() => workOutPage(this.deps.db, this.deps.settings, from, !asked));
          changed += page.changed;
          after = page.next;
        } while (after !== null);
        // Asked again meanwhile: another round.
        if (asked) await this.deps.db.execute(sql`DELETE FROM setting WHERE key = ${FIXES_MARK} AND value = ${asked.value}::jsonb`);
        if (load !== null) await this.deps.db.execute(sql`DELETE FROM cve_record_change WHERE load_id <= ${load}::bigint`);
        await forgetChangedLists(this.deps.db, lists);
      }
    } finally {
      this.workingOut = false;
    }
    if (changed > 0) {
      this.deps.logger.info({ changed }, "fixes worked out again");
      this.recounting++;
      try {
        await this.refreshFigures();
      } finally {
        this.recounting--;
      }
    }
    return changed;
  }

  /** Recounts every build's figures: after a suppression changes, or malware moved in or out. */
  async refreshFigures(): Promise<void> {
    const dbStatus = await this.deps.scanner.dbStatus().catch(() => null);
    if (!dbStatus?.builtAt) return;
    const availability = await this.deps.scanner.availability().catch(() => null);
    await this.refreshScanSummaries(availability?.version ?? null);
  }
}
