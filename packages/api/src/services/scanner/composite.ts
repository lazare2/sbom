import { open } from "node:fs/promises";
import { XRAY_NAMING } from "./xray-coordinates.js";
import type { FastifyBaseLogger } from "fastify";
import type { VulnScanner, VulnScannerSettings, VulnScannerStatus, VulnScannerTiming, VulnDbUpdateOutcome } from "@sbom/shared";
import { vulnScanners, VULN_SCANNER_LABELS } from "@sbom/shared";
import type { ParsedFinding } from "./grype-output.js";
import { mergeFindings } from "./merge.js";
import type {
  DbUpdateResult,
  MatchResult,
  ReachabilityResult,
  ScannablePackage,
  ScannerAvailability,
  ScannerDbStatus,
  VulnerabilityScanner,
} from "./types.js";

/**
 * Every switched-on scanner, presented to the rest of the platform as one.
 *
 * The sweep, the database service and the fix advisor all talk to a single
 * `VulnerabilityScanner`; this is it. A match runs each usable scanner over the batch and
 * merges the results (see `mergeFindings`), so every finding stored records which scanners
 * reported it.
 *
 * ## Run the ones that work
 *
 * A scanner that is switched on but cannot run - binary missing, database never downloaded,
 * a firewall not yet opened for it - is left out of the sweep rather than stopping it, and
 * the admin screen says why. Leaving it out has to be undone when it recovers, which is what
 * the watermark below is for.
 *
 * ## The watermark
 *
 * The sweep decides what to re-assess by comparing each component's stamp with one
 * timestamp. With one database that timestamp was its build date. With several, it is the
 * moment the *set* last changed: which scanners are usable, and each one's database build.
 * That set is fingerprinted, and when the fingerprint differs from the stored one the
 * watermark moves to now. So any database update, a scanner switched on or off, or one that
 * failed and came back, re-queues the estate - and every existing "older than the
 * watermark" query keeps its meaning unchanged.
 *
 * A scanner that fails during a match is suspended for a while and the batch is abandoned
 * rather than stored without it; the next tick runs without it, under a new fingerprint, and
 * its return produces another.
 *
 * ## Only the scanner that changed runs again
 *
 * Each scanner's own answer per package is stored (`component_scan_result`) with the database
 * build and scanner version it came from. When the watermark re-queues the estate, a scanner
 * runs only for the packages whose stored answer is out of date for it; the others' stored
 * answers are merged with it unchanged. So a new Trivy database runs Trivy over the estate,
 * not Grype, OSV and Xray as well, and switching a scanner off or on only merges again.
 */

/**
 * A scanner that throws during a match sits out before it is tried again: 30 minutes, then
 * twice as long after each further failure, up to a day. Its return re-queues the estate, so
 * a fixed short pause would turn one broken scanner into a full re-assessment every half
 * hour; the doubling keeps that rare while a scanner that recovers is back within the hour.
 */
const SUSPEND_MS = 30 * 60 * 1000;
const SUSPEND_MAX_MS = 24 * 60 * 60 * 1000;

/** Member state is cached briefly: the admin page polls status, and each check spawns a process. */
const STATE_TTL_MS = 10_000;

/**
 * Part of the watermark fingerprint. Raise it when `mergeFindings` changes what counts as one
 * finding, so every stored package is matched again under the new rule.
 */
const MERGE_RULES = 3;

/**
 * Part of each stored answer's rules. Raise it when `ParsedFinding` changes shape, so answers
 * stored in the old shape are not merged as if they were current.
 */
const STORED_FORMAT = 2;

/** One scanner's stored answer for one package; see `component_scan_result`. */
export interface StoredScanResult {
  componentId: number;
  scanner: VulnScanner;
  dbBuiltAt: Date;
  rules: string;
  findings: ParsedFinding[];
}

export interface ScanResultStore {
  /** The stored answers of these scanners for these packages, findings with `componentId` and `source` set. */
  read(componentIds: readonly number[], scanners: readonly VulnScanner[]): Promise<StoredScanResult[]>;
  write(results: readonly StoredScanResult[]): Promise<void>;
}

export interface ScannerMember {
  name: VulnScanner;
  scanner: VulnerabilityScanner;
}

interface MemberState extends ScannerMember {
  availability: ScannerAvailability;
  db: ScannerDbStatus;
  usable: boolean;
  problem: string | null;
}

export interface WatermarkStore {
  read(): Promise<{ fingerprint: string; at: Date } | null>;
  write(value: { fingerprint: string; at: Date }): Promise<void>;
}

/** What, besides the database build, a stored answer depends on: the scanner's version and naming rules. */
function rulesOf(state: { name: VulnScanner; availability: ScannerAvailability }): string {
  const parts = [`v${state.availability.version ?? ""}`, `format@${STORED_FORMAT}`];
  if (state.name === "xray") parts.push(`names@${XRAY_NAMING}`);
  return parts.join(" ");
}

export class CompositeScanner implements VulnerabilityScanner {
  readonly name = "composite";
  private cache: { at: number; states: MemberState[] } | null = null;
  private readonly suspended = new Map<VulnScanner, { until: number; reason: string }>();
  /** Consecutive failed matches per scanner, for the back-off. Cleared by a successful match. */
  private readonly failures = new Map<VulnScanner, number>();
  /** Recent batch times per scanner, for the Scanners card: [packages, ms] pairs. */
  private readonly timings = new Map<VulnScanner, { recent: Array<[number, number]>; batches: number; at: number }>();

  constructor(
    private readonly deps: {
      /** The switched-on scanners, resolved per call so settings changes apply at once. */
      members: () => Promise<ScannerMember[]>;
      settings: () => Promise<VulnScannerSettings>;
      watermarkStore: WatermarkStore;
      /** Each scanner's stored answers per package. */
      results: ScanResultStore;
      /**
       * For these advisory names (as reported), the stored advisory carrying each one - as
       * its id or an alias - keyed by the upper-cased name.
       */
      knownAdvisories: (names: string[]) => Promise<Map<string, string>>;
      /** Which of these ids carry an accepted risk in force, upper-cased. */
      acceptedAdvisories: (ids: string[]) => Promise<Set<string>>;
      /** Where each scanner's database comes from, for the admin screen. */
      updateSources: Record<VulnScanner, () => Promise<string | null>>;
      logger: FastifyBaseLogger;
    },
  ) {}

  /** Forget cached member state, after anything that changes it. */
  invalidate(): void {
    this.cache = null;
  }

  private async states(): Promise<MemberState[]> {
    if (this.cache && Date.now() - this.cache.at < STATE_TTL_MS) return this.cache.states;
    const members = await this.deps.members();
    const states = await Promise.all(
      members.map(async (member): Promise<MemberState> => {
        const [availability, db] = await Promise.all([
          member.scanner.availability(),
          member.scanner.dbStatus(),
        ]);
        const suspension = this.suspended.get(member.name);
        const suspendedNow = suspension !== undefined && suspension.until > Date.now();
        if (suspension && !suspendedNow) this.suspended.delete(member.name);
        const problem = !availability.available
          ? (availability.attempts.at(-1)?.reason ?? "not available")
          : !db.present || db.builtAt === null
            ? (db.error ?? "no database installed")
            : suspendedNow
              ? `failed during the last match and sits out until ${new Date(suspension!.until).toISOString()}: ${suspension!.reason}`
              : null;
        return { ...member, availability, db, usable: problem === null, problem };
      }),
    );
    this.cache = { at: Date.now(), states };
    return states;
  }

  private async usable(): Promise<MemberState[]> {
    return (await this.states()).filter((s) => s.usable);
  }

  /** Each scanner's state for the admin screen, switched on or not. */
  async memberStatuses(): Promise<VulnScannerStatus[]> {
    const [settings, states] = await Promise.all([this.deps.settings(), this.states()]);
    return Promise.all(
      vulnScanners.map(async (name): Promise<VulnScannerStatus> => {
        const state = states.find((s) => s.name === name);
        return {
          name,
          enabled: settings[name],
          available: state?.availability.available ?? false,
          version: state?.availability.version ?? null,
          problem: state ? state.problem : null,
          database: {
            present: state?.db.present ?? false,
            builtAt: state?.db.builtAt?.toISOString() ?? null,
            path: state?.db.path ?? null,
          },
          updateSource: await this.deps.updateSources[name]().catch(() => null),
          timing: this.timingOf(name),
        };
      }),
    );
  }

  async availability(): Promise<ScannerAvailability> {
    const states = await this.states();
    const running = states.filter((s) => s.availability.available);
    return {
      available: running.length > 0,
      version: running.map((s) => `${VULN_SCANNER_LABELS[s.name]} ${s.availability.version ?? ""}`.trim()).join(" · ") || null,
      path: running.map((s) => s.availability.path).filter(Boolean).join(", ") || null,
      resolvedBy: "composite",
      supportedDbSchema: null,
      attempts: states
        .filter((s) => s.problem !== null)
        .map((s) => ({ strategy: s.name, location: s.availability.path ?? s.name, reason: `${VULN_SCANNER_LABELS[s.name]}: ${s.problem}` })),
    };
  }

  /** Present when any scanner can match, and dated by the watermark - see the class comment. */
  async dbStatus(): Promise<ScannerDbStatus> {
    const states = await this.states();
    const usable = states.filter((s) => s.usable);
    const problems = states.filter((s) => s.problem !== null).map((s) => `${VULN_SCANNER_LABELS[s.name]}: ${s.problem}`);
    const builtAt = await this.watermark();
    return {
      present: usable.length > 0 && builtAt !== null,
      builtAt,
      schemaVersion: usable.map((s) => s.name).join("+") || null,
      valid: usable.length > 0,
      error: usable.length === 0 ? problems.join(" ") || "No scanner is switched on." : null,
      path: null,
    };
  }

  /** Which scanners and which database builds the current findings come from. */
  private fingerprint(usable: MemberState[]): string {
    const parts = [
      ...usable.map((s) => `${s.name}@${s.db.builtAt!.toISOString()}@${s.availability.version ?? ""}`).sort(),
      `merge@${MERGE_RULES}`,
    ];
    // Packages sent to Xray under names it did not know came back "nothing found"; a change
    // in how names are written must match them all again.
    if (usable.some((s) => s.name === "xray")) parts.push(`xray-names@${XRAY_NAMING}`);
    return parts.join("|");
  }

  async watermark(): Promise<Date | null> {
    const usable = await this.usable();
    if (usable.length === 0) return null;
    const fingerprint = this.fingerprint(usable);
    const stored = await this.deps.watermarkStore.read();
    if (stored && stored.fingerprint === fingerprint) return stored.at;
    const at = new Date();
    await this.deps.watermarkStore.write({ fingerprint, at });
    this.deps.logger.info({ fingerprint, previous: stored?.fingerprint ?? null }, "vulnerability scanner set changed; estate re-queued");
    return at;
  }

  async listingUrl(): Promise<string> {
    const states = await this.states();
    const urls = await Promise.all(states.map((s) => s.scanner.listingUrl().catch(() => null)));
    return urls.filter(Boolean).join(" · ");
  }

  async checkReachable(): Promise<ReachabilityResult> {
    const states = await this.states();
    const results = await Promise.all(states.map((s) => s.scanner.checkReachable()));
    const failed = results.filter((r) => !r.reachable);
    return {
      reachable: failed.length < results.length,
      url: results.map((r) => r.url).join(" · "),
      message: failed.length > 0 ? failed.map((r) => r.message).join(" ") : null,
    };
  }

  /**
   * Update every switched-on scanner's database, one after another.
   *
   * Reported as one attempt with a line per scanner. "Updated" when any of them installed a
   * newer database - one scanner's firewall rule not being open yet must not hide that the
   * others did update.
   */
  async updateDb(): Promise<DbUpdateResult> {
    const before = await this.watermark();
    const states = await this.states();
    const outcomes: Array<{ name: VulnScanner; result: DbUpdateResult }> = [];
    for (const state of states) {
      if (!state.availability.available) {
        outcomes.push({
          name: state.name,
          result: {
            outcome: "failed",
            message: `not available: ${state.problem ?? "unknown reason"}`,
            builtBefore: null,
            builtAfter: null,
            schemaVersion: null,
            sourceUrl: null,
          },
        });
        continue;
      }
      try {
        outcomes.push({ name: state.name, result: await state.scanner.updateDb() });
      } catch (err) {
        outcomes.push({
          name: state.name,
          result: {
            outcome: "failed",
            message: err instanceof Error ? err.message : String(err),
            builtBefore: null,
            builtAfter: null,
            schemaVersion: null,
            sourceUrl: null,
          },
        });
      }
    }
    this.invalidate();
    const after = await this.watermark();

    const kinds = outcomes.map((o) => o.result.outcome);
    const outcome: VulnDbUpdateOutcome = kinds.some((k) => k === "updated" || k === "imported")
      ? "updated"
      : kinds.every((k) => k === "already-current")
        ? "already-current"
        : kinds.every((k) => k === "unreachable")
          ? "unreachable"
          : kinds.some((k) => k === "already-current")
            ? "already-current"
            : "failed";

    return {
      outcome,
      message: outcomes.map((o) => `${VULN_SCANNER_LABELS[o.name]}: ${o.result.message}`).join(" | ").slice(0, 2000),
      builtBefore: before,
      builtAfter: after,
      schemaVersion: (await this.usable()).map((s) => s.name).join("+") || null,
      sourceUrl: outcomes.map((o) => o.result.sourceUrl).filter(Boolean).join(" · ") || null,
    };
  }

  /**
   * Import a database archive by hand, routed by what it is: a zstd archive is Grype's, a
   * gzip archive is Trivy's.
   */
  async importDb(archivePath: string): Promise<DbUpdateResult> {
    const head = Buffer.alloc(4);
    const handle = await open(archivePath, "r");
    try {
      await handle.read(head, 0, 4, 0);
    } finally {
      await handle.close();
    }
    const target: VulnScanner = head[0] === 0x1f && head[1] === 0x8b ? "trivy" : "grype";
    const member = (await this.deps.members()).find((m) => m.name === target);
    if (!member) {
      return {
        outcome: "failed",
        message: `This looks like a ${VULN_SCANNER_LABELS[target]} database, and ${VULN_SCANNER_LABELS[target]} is switched off.`,
        builtBefore: null,
        builtAfter: null,
        schemaVersion: null,
        sourceUrl: archivePath,
      };
    }
    const result = await member.scanner.importDb(archivePath);
    this.invalidate();
    return { ...result, message: `${VULN_SCANNER_LABELS[target]}: ${result.message}` };
  }

  private recordTiming(name: VulnScanner, packages: number, ms: number): void {
    const entry = this.timings.get(name) ?? { recent: [], batches: 0, at: 0 };
    entry.recent.push([packages, ms]);
    if (entry.recent.length > 20) entry.recent.shift();
    entry.batches++;
    entry.at = Date.now();
    this.timings.set(name, entry);
  }

  private timingOf(name: VulnScanner): VulnScannerTiming | null {
    const entry = this.timings.get(name);
    const last = entry?.recent.at(-1);
    if (!entry || !last) return null;
    const packages = entry.recent.reduce((n, [p]) => n + p, 0);
    const ms = entry.recent.reduce((n, [, m]) => n + m, 0);
    return {
      lastBatchPackages: last[0],
      lastBatchSeconds: Math.round(last[1] / 100) / 10,
      secondsPer1000: packages > 0 ? Math.round((ms / packages) * 10) / 10 : 0,
      batches: entry.batches,
      at: new Date(entry.at).toISOString(),
    };
  }

  async match(packages: readonly ScannablePackage[]): Promise<MatchResult> {
    const submittedComponentIds = packages.map((p) => p.componentId);
    const usable = await this.usable();
    const watermark = await this.watermark();
    if (packages.length === 0 || usable.length === 0) {
      return { findings: [], grypeVersion: null, dbBuiltAt: watermark, unmappedFindings: 0, submittedComponentIds };
    }

    /*
      Which packages each scanner has to answer for: those with no stored answer from it, or
      one from another database build or scanner version, or that must be checked afresh.
    */
    const stored = new Map<string, StoredScanResult>();
    // A transient package's id is not a stored package's: reading by it would borrow a stranger's answer.
    const storedIds = packages.filter((p) => !p.transient).map((p) => p.componentId);
    for (const r of storedIds.length > 0 ? await this.deps.results.read(storedIds, usable.map((s) => s.name)) : []) {
      stored.set(`${r.scanner}:${r.componentId}`, r);
    }
    const todoOf = new Map<VulnScanner, ScannablePackage[]>();
    for (const state of usable) {
      const builtAt = state.db.builtAt!.getTime();
      const rules = rulesOf(state);
      todoOf.set(
        state.name,
        packages.filter((p) => {
          if (p.recheckAll || p.transient) return true;
          const answer = stored.get(`${state.name}:${p.componentId}`);
          return !answer || answer.dbBuiltAt.getTime() !== builtAt || answer.rules !== rules;
        }),
      );
    }

    const collected: ParsedFinding[] = [];
    let unmappedFindings = 0;
    const runOne = async (state: MemberState): Promise<MatchResult> => {
      const todo = todoOf.get(state.name)!;
      if (todo.length === 0) {
        return { findings: [], grypeVersion: null, dbBuiltAt: null, unmappedFindings: 0, submittedComponentIds: [] };
      }
      const started = Date.now();
      const result = await state.scanner.match(todo);
      this.recordTiming(state.name, todo.length, Date.now() - started);
      if (result.unmappedFindings > 0) {
        this.deps.logger.warn(
          { scanner: state.name, unmapped: result.unmappedFindings, batch: packages.length },
          `${VULN_SCANNER_LABELS[state.name]} reported findings that could not be tied to a package in the batch`,
        );
      }
      return result;
    };
    /*
      The local scanners one after another: each holds its whole database in memory. Xray is a
      remote service holding nothing here, so it runs alongside them; the batch takes as long
      as the slower of the two instead of their sum.
    */
    const local = usable.filter((s) => s.name !== "xray");
    const remote = usable.filter((s) => s.name === "xray");
    const outcomes: Array<{ state: MemberState; result?: MatchResult; error?: unknown }> = [];
    let localFailed = false;
    const localChain = (async () => {
      for (const state of local) {
        if (localFailed) break;
        try {
          outcomes.push({ state, result: await runOne(state) });
        } catch (error) {
          localFailed = true;
          outcomes.push({ state, error });
        }
      }
    })();
    const remoteRuns = remote.map(async (state) => {
      try {
        outcomes.push({ state, result: await runOne(state) });
      } catch (error) {
        outcomes.push({ state, error });
      }
    });
    await Promise.all([localChain, ...remoteRuns]);

    // In the order the scanners are listed, so merging does not depend on which finished first.
    outcomes.sort((a, b) => usable.indexOf(a.state) - usable.indexOf(b.state));
    const failed = outcomes.filter((o) => o.error !== undefined);
    // Store what answered, even when another scanner failed: that answer stays good.
    const fresh: StoredScanResult[] = [];
    for (const { state, result } of outcomes) {
      if (!result) continue;
      const todo = todoOf.get(state.name)!.filter((p) => !p.transient);
      if (todo.length === 0) continue;
      const byComponent = new Map<number, ParsedFinding[]>(todo.map((p) => [p.componentId, []]));
      for (const f of result.findings) byComponent.get(f.componentId)?.push({ ...f, source: state.name });
      for (const [componentId, findings] of byComponent) {
        fresh.push({ componentId, scanner: state.name, dbBuiltAt: state.db.builtAt!, rules: rulesOf(state), findings });
      }
    }
    if (fresh.length > 0) await this.deps.results.write(fresh);

    for (const { state, error } of failed) {
      const reason = error instanceof Error ? error.message : String(error);
      const failures = (this.failures.get(state.name) ?? 0) + 1;
      this.failures.set(state.name, failures);
      const pause = Math.min(SUSPEND_MAX_MS, SUSPEND_MS * 2 ** (failures - 1));
      this.suspended.set(state.name, { until: Date.now() + pause, reason: reason.slice(0, 300) });
      this.deps.logger.warn({ scanner: state.name, err: error }, "scanner failed during a match; suspended, batch abandoned");
    }
    for (const { state, result } of outcomes) {
      if (!result) continue;
      // A scanner that answered is cleared even when another failed: its own back-off restarts.
      this.failures.delete(state.name);
      collected.push(...result.findings.map((f) => ({ ...f, source: state.name })));
      unmappedFindings += result.unmappedFindings;
      // The packages it did not have to answer for again: its stored answer.
      const asked = new Set(todoOf.get(state.name)!.map((p) => p.componentId));
      for (const p of packages) {
        if (asked.has(p.componentId)) continue;
        const answer = stored.get(`${state.name}:${p.componentId}`);
        if (answer) collected.push(...answer.findings.map((f) => ({ ...f, componentId: p.componentId, source: state.name })));
      }
    }
    if (failed.length > 0) {
      this.invalidate();
      const first = failed[0]!;
      const reason = first.error instanceof Error ? first.error.message : String(first.error);
      throw new Error(`${VULN_SCANNER_LABELS[first.state.name]} failed while matching: ${reason}`);
    }

    const names = [...new Set(collected.flatMap((f) => [f.vulnerabilityId, ...f.aliases]))];
    const [known, accepted] = await Promise.all([
      this.deps.knownAdvisories(names),
      this.deps.acceptedAdvisories([...new Set(collected.map((f) => f.vulnerabilityId))]),
    ]);
    return {
      findings: mergeFindings(collected, known, accepted),
      grypeVersion: usable.map((s) => `${s.name} ${s.availability.version ?? ""}`.trim()).join(", "),
      dbBuiltAt: watermark,
      unmappedFindings,
      submittedComponentIds,
    };
  }
}
