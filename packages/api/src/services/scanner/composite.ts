import { open } from "node:fs/promises";
import { XRAY_NAMING } from "./xray-coordinates.js";
import type { FastifyBaseLogger } from "fastify";
import type { VulnScanner, VulnScannerSettings, VulnScannerStatus, VulnScannerTiming, VulnDbUpdateOutcome } from "@sbom/shared";
import { vulnScanners, VULN_SCANNER_LABELS } from "@sbom/shared";
import type { ParsedFinding } from "./grype-output.js";
import { LocalGate, type GatePriority } from "./local-gate.js";
import { ADVISORY_RULE, advisoriesFor as findAdvisories, byName, findingNames, type AdvisoryRecord, type AdvisoryStore } from "./advisories.js";
import { forInstalled, withFix } from "./fix-versions.js";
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
 * not Grype and OSV as well, and switching a scanner off or on only merges again.
 *
 * ## Xray keeps its own time
 *
 * Xray is somebody else's server with no database date, so it has no part in the watermark
 * beyond being switched on or off. `ask` runs the local scanners only and `merge` adds Xray's
 * stored answer, whatever its age; `askXray` fetches a new one, called by the Xray lane
 * (`xray-lane.ts`) at its own pace. A slow or unreachable Xray therefore holds up nothing.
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
const MERGE_RULES = 4;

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
  /** The scanner has no name for this package, so it was not asked. Never read as "nothing found". */
  skipped?: boolean;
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

/** What, besides the database build, a stored answer depends on: the scanner's version. */
function rulesOf(state: { name: VulnScanner; availability: ScannerAvailability }): string {
  return `v${state.availability.version ?? ""} ${FORMAT_RULE}${state.name === "osv" ? ` ${ADVISORY_RULE}` : ""}`;
}

const FORMAT_RULE = `format@${STORED_FORMAT}`;

/**
 * The same for Xray, whose version is left out: a new Xray version is picked up by the normal
 * round. Answers stored before 0.13.0 carry the version in front, so this is looked for inside
 * the stored text rather than compared with it.
 */
export const XRAY_RULES = `${FORMAT_RULE} names@${XRAY_NAMING}`;

export interface InstalledPackage {
  version: string | null;
  purl: string | null;
}

/** Two answers' findings compared by content, whatever order the keys and rows are in. */
function sameFindings(a: readonly ParsedFinding[], b: readonly ParsedFinding[]): boolean {
  const canonical = (value: unknown): unknown =>
    Array.isArray(value)
      ? value.map(canonical)
      : value && typeof value === "object"
        ? Object.fromEntries(Object.entries(value).sort(([x], [y]) => (x < y ? -1 : 1)).map(([k, v]) => [k, canonical(v)]))
        : value;
  const key = (list: readonly ParsedFinding[]) =>
    JSON.stringify(list.map(({ componentId: _c, source: _s, ...rest }) => JSON.stringify(canonical(rest))).sort());
  return a.length === b.length && key(a) === key(b);
}

type AdvisoriesOf = (f: ParsedFinding) => AdvisoryRecord[];

/** The names an advisory about this finding can be kept under. */
const advisoryNames = (f: ParsedFinding): string[] => findingNames(f.vulnerabilityId, f.aliases, f.sources ?? []);

export class CompositeScanner implements VulnerabilityScanner {
  readonly name = "composite";
  private cache: { at: number; states: MemberState[] } | null = null;
  /** Kept apart, so nothing that needs only the local scanners waits for Xray to answer. */
  private xrayCache: { at: number; state: MemberState | null } | null = null;
  private readingXray: Promise<MemberState | null> | null = null;
  private movingWatermark: Promise<Date> | null = null;
  private readonly gate: LocalGate;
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
      /** OSV's advisories with every package they name. */
      advisories: AdvisoryStore;
      /**
       * For these advisory names (as reported), the stored advisory carrying each one - as
       * its id or an alias - keyed by the upper-cased name.
       */
      knownAdvisories: (names: string[]) => Promise<Map<string, string>>;
      /** Which of these ids carry an accepted risk in force, upper-cased. */
      acceptedAdvisories: (ids: string[]) => Promise<Set<string>>;
      /** The installed version and purl of these packages, for leaving out fixes that are older. */
      installed: (componentIds: number[]) => Promise<Map<number, InstalledPackage>>;
      /** Where each scanner's database comes from, for the admin screen. */
      updateSources: Record<VulnScanner, () => Promise<string | null>>;
      logger: FastifyBaseLogger;
      /** Shared with the scanners, which put new databases in place through it. */
      gate?: LocalGate;
    },
  ) {
    this.gate = deps.gate ?? new LocalGate();
  }

  /** Forget cached member state, after anything that changes it. */
  invalidate(): void {
    this.cache = null;
    this.readingLocal = null;
    this.xrayCache = null;
    this.readingXray = null;
  }

  private async stateOf(member: ScannerMember): Promise<MemberState> {
    const [availability, db] = await Promise.all([member.scanner.availability(), member.scanner.dbStatus()]);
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
  }

  private readingLocal: Promise<MemberState[]> | null = null;

  /** The local scanners' states, read once for callers asking together. */
  private localStates(): Promise<MemberState[]> {
    if (this.cache && Date.now() - this.cache.at < STATE_TTL_MS) return Promise.resolve(this.cache.states);
    if (this.readingLocal) return this.readingLocal;
    const read: Promise<MemberState[]> = this.deps
      .members()
      .then((all) => all.filter((m) => m.name !== "xray"))
      .then((members) => this.gate.steady(() => Promise.all(members.map((m) => this.stateOf(m)))))
      .then((states) => {
        // A read begun before a settings change must not be kept after it.
        if (this.readingLocal === read) this.cache = { at: Date.now(), states };
        return states;
      })
      .finally(() => {
        if (this.readingLocal === read) this.readingLocal = null;
      });
    this.readingLocal = read;
    return read;
  }

  private async xrayMember(): Promise<ScannerMember | null> {
    return (await this.deps.members()).find((m) => m.name === "xray") ?? null;
  }

  /** Xray's state, asked for over the network. Null when it is switched off. */
  private xrayState(): Promise<MemberState | null> {
    if (this.xrayCache && Date.now() - this.xrayCache.at < STATE_TTL_MS) return Promise.resolve(this.xrayCache.state);
    if (this.readingXray) return this.readingXray;
    const read: Promise<MemberState | null> = this.xrayMember()
      .then((member) => (member ? this.stateOf(member) : null))
      .then((state) => {
        // A read begun before a settings change must not be kept after it.
        if (this.readingXray === read) this.xrayCache = { at: Date.now(), state };
        return state;
      })
      .finally(() => {
        if (this.readingXray === read) this.readingXray = null;
      });
    this.readingXray = read;
    return read;
  }

  /** Every member's state. Waits for Xray only when no local scanner can work without it. */
  private async states(waitForXray = false): Promise<MemberState[]> {
    const local = await this.localStates();
    if (waitForXray || !local.some((s) => s.usable)) {
      const xray = await this.xrayState();
      return xray ? [...local, xray] : local;
    }
    const known = this.xrayCache?.state;
    this.xrayState().catch(() => undefined);
    return known ? [...local, known] : local;
  }

  private async usableLocal(): Promise<MemberState[]> {
    return (await this.localStates()).filter((s) => s.usable);
  }

  /** Each scanner's state for the admin screen, switched on or not. */
  async memberStatuses(): Promise<VulnScannerStatus[]> {
    const [settings, states] = await Promise.all([this.deps.settings(), this.states(true)]);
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
    // Xray by being switched on, not by answering now: otherwise every outage would re-queue the estate.
    const names: string[] = usable.filter((s) => s.name !== "xray").map((s) => s.name);
    if (await this.xrayMember()) names.push("xray");
    return {
      present: usable.length > 0 && builtAt !== null,
      builtAt,
      schemaVersion: names.join("+") || null,
      valid: usable.length > 0,
      error: usable.length === 0 ? problems.join(" ") || "No scanner is switched on." : null,
      path: null,
    };
  }

  /** Which local scanners and database builds the findings come from, and whether Xray adds to them. */
  private fingerprint(usable: MemberState[], xray: boolean): string {
    return [
      ...usable.map((s) => `${s.name}@${s.db.builtAt!.toISOString()}@${s.availability.version ?? ""}`).sort(),
      ...(xray ? ["xray@on"] : []),
      `merge@${MERGE_RULES}`,
    ].join("|");
  }

  async watermark(): Promise<Date | null> {
    const usable = await this.usableLocal();
    const xray = (await this.xrayMember()) !== null;
    if (usable.length === 0 && !(xray && (await this.xrayState())?.usable)) return null;
    const fingerprint = this.fingerprint(usable, xray);
    // One at a time: two callers noticing the same change must not each move it.
    while (this.movingWatermark) await this.movingWatermark.catch(() => undefined);
    const stored = this.deps.watermarkStore.read().then(async (stored) => {
      if (stored && stored.fingerprint === fingerprint) return stored.at;
      const at = new Date();
      await this.deps.watermarkStore.write({ fingerprint, at });
      this.deps.logger.info({ fingerprint, previous: stored?.fingerprint ?? null }, "vulnerability scanner set changed; estate re-queued");
      return at;
    });
    this.movingWatermark = stored;
    try {
      return await stored;
    } finally {
      if (this.movingWatermark === stored) this.movingWatermark = null;
    }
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
   * Update every switched-on local scanner's database, one after another. Matching goes on
   * meanwhile: each scanner downloads beside its live database and swaps it in at the end.
   *
   * Reported as one attempt with a line per scanner. "Updated" when any of them installed a
   * newer database - one scanner's firewall rule not being open yet must not hide that the
   * others did update.
   */
  async updateDb(): Promise<DbUpdateResult> {
    const before = await this.watermark();
    const states = await this.localStates();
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
        // In use from the next batch on, without waiting for the other downloads.
        this.cache = null;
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
      schemaVersion: (await this.usableLocal()).map((s) => s.name).join("+") || null,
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

  /**
   * Matches a batch: the local scanners where their stored answers are out of date, merged with
   * whatever Xray last said. Versions nobody has installed (`transient`) have no stored answers,
   * so every scanner is asked about them, Xray included.
   */
  async match(packages: readonly ScannablePackage[]): Promise<MatchResult> {
    if (packages.some((p) => p.transient)) return this.matchTransient(packages);
    const asked = await this.ask(packages);
    const findings = asked.submittedComponentIds.length > 0 ? await this.merge(asked.submittedComponentIds) : [];
    return { ...asked, findings };
  }

  /** Runs each scanner over the packages, one at a time, recording how long it took. */
  private async runMember(state: ScannerMember, packages: readonly ScannablePackage[], priority: GatePriority): Promise<MatchResult> {
    const run = async () => {
      const started = Date.now();
      const result = await state.scanner.match(packages);
      this.recordTiming(state.name, packages.length, Date.now() - started);
      return result;
    };
    const result = state.name === "xray" ? await run() : await this.gate.run(priority, run);
    if (result.unmappedFindings > 0) {
      this.deps.logger.warn(
        { scanner: state.name, unmapped: result.unmappedFindings, batch: packages.length },
        `${VULN_SCANNER_LABELS[state.name]} reported findings that could not be tied to a package in the batch`,
      );
    }
    return result;
  }

  /** The scanner sits out for a while; the error to abandon the batch with is returned. */
  private suspend(state: ScannerMember, error: unknown): Error {
    const reason = error instanceof Error ? error.message : String(error);
    const failures = (this.failures.get(state.name) ?? 0) + 1;
    this.failures.set(state.name, failures);
    const pause = Math.min(SUSPEND_MAX_MS, SUSPEND_MS * 2 ** (failures - 1));
    this.suspended.set(state.name, { until: Date.now() + pause, reason: reason.slice(0, 300) });
    this.deps.logger.warn({ scanner: state.name, err: error }, "scanner failed during a match; suspended, batch abandoned");
    this.invalidate();
    return new Error(`${VULN_SCANNER_LABELS[state.name]} failed while matching: ${reason}`);
  }

  /**
   * Brings the local scanners' stored answers for these packages up to date. A scanner runs only
   * for the packages with no answer from it, one from another database build or version, or that
   * must be checked afresh. Each answer is stored as it arrives, so it stays good when the next
   * scanner fails.
   */
  async ask(packages: readonly ScannablePackage[], priority: GatePriority = "recheck"): Promise<MatchResult> {
    const usable = await this.usableLocal();
    const watermark = await this.watermark();
    const done: MatchResult = {
      findings: [],
      grypeVersion: usable.map((s) => `${s.name} ${s.availability.version ?? ""}`.trim()).join(", ") || null,
      dbBuiltAt: watermark,
      unmappedFindings: 0,
      submittedComponentIds: packages.map((p) => p.componentId),
    };
    if (packages.length === 0 || usable.length === 0) return done;

    const stored = new Map<string, StoredScanResult>();
    for (const r of await this.deps.results.read(done.submittedComponentIds, usable.map((s) => s.name))) {
      stored.set(`${r.scanner}:${r.componentId}`, r);
    }
    for (const state of usable) {
      const builtAt = state.db.builtAt!;
      const rules = rulesOf(state);
      const todo = packages.filter((p) => {
        if (p.recheckAll) return true;
        const answer = stored.get(`${state.name}:${p.componentId}`);
        return !answer || answer.dbBuiltAt.getTime() !== builtAt.getTime() || answer.rules !== rules;
      });
      if (todo.length === 0) continue;
      let result: MatchResult;
      try {
        result = await this.runMember(state, todo, priority);
      } catch (error) {
        throw this.suspend(state, error);
      }
      this.failures.delete(state.name);
      done.unmappedFindings += result.unmappedFindings;
      const byComponent = new Map<number, ParsedFinding[]>(todo.map((p) => [p.componentId, []]));
      for (const f of result.findings) byComponent.get(f.componentId)?.push({ ...f, source: state.name });
      // Before the answers: an answer that is stored promises that its advisories are.
      if (result.advisories?.length) await this.deps.advisories.write(result.advisories, builtAt);
      await this.deps.results.write(
        [...byComponent].map(([componentId, findings]) => ({ componentId, scanner: state.name, dbBuiltAt: builtAt, rules, findings })),
      );
    }
    return done;
  }

  /** The switched-on scanners' stored answers for these packages, merged into one list. */
  async merge(componentIds: readonly number[]): Promise<ParsedFinding[]> {
    const names = (await this.usableLocal()).map((s) => s.name);
    if (await this.xrayMember()) names.push("xray");
    // OSV sitting out after an error adds no findings, but what its advisories say still counts.
    const osvOn = (await this.localStates()).some((s) => s.name === "osv");
    const stored = await this.deps.results.read(componentIds, osvOn && !names.includes("osv") ? [...names, "osv"] : names);
    const osvSaid = new Map(stored.filter((a) => a.scanner === "osv" && a.rules.includes(ADVISORY_RULE)).map((a) => [a.componentId, a.dbBuiltAt]));
    const answers = stored.filter((a) => names.includes(a.scanner) && !a.skipped && a.rules.includes(FORMAT_RULE));
    // In the order the scanners are listed, so merging does not depend on which answered first.
    answers.sort((a, b) => names.indexOf(a.scanner) - names.indexOf(b.scanner));
    const collected = answers.flatMap((a) => a.findings.map((f) => ({ ...f, componentId: a.componentId, source: a.scanner })));
    return this.combine(collected, await this.deps.installed([...new Set(collected.map((f) => f.componentId))]), async (merged) => {
      const known = await this.deps.advisories.read([...new Set(merged.filter((f) => osvSaid.has(f.componentId)).flatMap(advisoryNames))]);
      // As new as OSV's answer for this package: what OSV sent for others since then is no older.
      return (f) => {
        const said = osvSaid.get(f.componentId);
        return said ? findAdvisories(advisoryNames(f), known).filter((a) => a.osvBuiltAt >= said) : [];
      };
    });
  }

  /**
   * Asks Xray about these packages and stores its answers. Returns the packages whose answer is
   * not what was stored before, which are the only ones that need merging again. Throws when Xray
   * does not answer; the stored answers then stay as they were.
   */
  async askXray(packages: readonly ScannablePackage[]): Promise<{ changed: number[] }> {
    const member = await this.xrayMember();
    if (!member || packages.length === 0) return { changed: [] };
    const epoch = await member.scanner.watermark();
    if (!epoch) {
      const { attempts } = await member.scanner.availability();
      throw new Error(attempts.at(-1)?.reason ?? "JFrog Xray is not connected.");
    }
    const result = await this.runMember(member, packages, "recheck");
    const asked = new Set(result.submittedComponentIds);
    const byComponent = new Map<number, ParsedFinding[]>(packages.map((p) => [p.componentId, []]));
    for (const f of result.findings) byComponent.get(f.componentId)?.push({ ...f, source: "xray" });

    const before = new Map((await this.deps.results.read([...byComponent.keys()], ["xray"])).map((r) => [r.componentId, r]));
    const answers = [...byComponent].map(([componentId, findings]): StoredScanResult => ({
      componentId, scanner: "xray", dbBuiltAt: epoch, rules: XRAY_RULES, findings, skipped: !asked.has(componentId),
    }));
    await this.deps.results.write(answers);
    return { changed: answers.filter((a) => !sameFindings(a.findings, before.get(a.componentId)?.findings ?? [])).map((a) => a.componentId) };
  }

  /** Whether Xray is the only scanner at work, so that a package counts as checked once it answered. */
  async xrayAlone(): Promise<boolean> {
    return (await this.usableLocal()).length === 0 && (await this.xrayMember()) !== null;
  }

  /**
   * Asks every scanner about versions somebody typed in. Unlike a sweep, a scanner that fails is
   * neither suspended nor waited for: what one person asks must not switch a scanner off for
   * everybody (OSV, say, has no data for a kind of package no build here has). `answeredBy` says
   * who answered; nobody means nothing was checked.
   */
  async checkOnce(packages: readonly ScannablePackage[]): Promise<MatchResult> {
    const usable = (await this.states(true)).filter((s) => s.usable);
    const ask = async (state: MemberState) => {
      try {
        const result = await this.runMember(state, packages, "advice");
        return result.submittedComponentIds.length > 0 ? { state, result } : null;
      } catch (error) {
        this.deps.logger.warn({ scanner: state.name, err: error }, "scanner could not check a version somebody asked about");
        return null;
      }
    };
    const outcomes = (await Promise.all(usable.map(ask))).filter((o) => o !== null);
    return {
      findings: await this.combine(
        outcomes.flatMap((o) => o.result.findings.map((f) => ({ ...f, source: o.state.name }))),
        new Map(packages.map((p) => [p.componentId, { version: p.version, purl: p.purl }])),
        this.justAsked(outcomes),
      ),
      grypeVersion: null,
      dbBuiltAt: await this.watermark(),
      unmappedFindings: 0,
      submittedComponentIds: outcomes.length > 0 ? packages.map((p) => p.componentId) : [],
      answeredBy: outcomes.map((o) => o.state.name),
    };
  }

  private async matchTransient(packages: readonly ScannablePackage[]): Promise<MatchResult> {
    const usable = (await this.states(true)).filter((s) => s.usable);
    const watermark = await this.watermark();
    const outcomes: Array<{ state: MemberState; result: MatchResult }> = [];
    let failure: Error | null = null;
    const runInTurn = async (states: MemberState[]) => {
      for (const state of states) {
        if (failure) return;
        try {
          outcomes.push({ state, result: await this.runMember(state, packages, "advice") });
          this.failures.delete(state.name);
        } catch (error) {
          failure ??= this.suspend(state, error);
        }
      }
    };
    await Promise.all([runInTurn(usable.filter((s) => s.name !== "xray")), runInTurn(usable.filter((s) => s.name === "xray"))]);
    if (failure) throw failure as Error;
    outcomes.sort((a, b) => usable.indexOf(a.state) - usable.indexOf(b.state));
    return {
      findings: await this.combine(
        outcomes.flatMap((o) => o.result.findings.map((f) => ({ ...f, source: o.state.name }))),
        new Map(packages.map((p) => [p.componentId, { version: p.version, purl: p.purl }])),
        this.justAsked(outcomes),
      ),
      grypeVersion: null,
      dbBuiltAt: watermark,
      unmappedFindings: outcomes.reduce((n, o) => n + o.result.unmappedFindings, 0),
      submittedComponentIds: usable.length > 0 ? packages.map((p) => p.componentId) : [],
      answeredBy: outcomes.filter((o) => o.result.submittedComponentIds.length > 0).map((o) => o.state.name),
    };
  }

  /** For answers that are not stored: the advisories OSV sent with them, or the kept ones while it sits out. */
  private justAsked(outcomes: ReadonlyArray<{ state: MemberState; result: MatchResult }>) {
    return async (merged: readonly ParsedFinding[]): Promise<AdvisoriesOf> => {
      const osv = outcomes.find((o) => o.state.name === "osv");
      if (!osv && !(await this.localStates()).some((s) => s.name === "osv")) return () => [];
      const known = osv ? byName(osv.result.advisories ?? []) : await this.deps.advisories.read([...new Set(merged.flatMap(advisoryNames))]);
      return (f) => findAdvisories(advisoryNames(f), known);
    };
  }

  private async combine(
    answers: ParsedFinding[],
    installed: ReadonlyMap<number, InstalledPackage>,
    advisories: (merged: readonly ParsedFinding[]) => Promise<AdvisoriesOf>,
  ): Promise<ParsedFinding[]> {
    const collected = answers.map((f) => {
      const pkg = installed.get(f.componentId);
      return forInstalled(f, pkg?.version ?? null, pkg?.purl ?? null);
    });
    const names = [...new Set(collected.flatMap((f) => [f.vulnerabilityId, ...f.aliases]))];
    const [known, accepted] = await Promise.all([
      this.deps.knownAdvisories(names),
      this.deps.acceptedAdvisories([...new Set(collected.map((f) => f.vulnerabilityId))]),
    ]);
    const merged = mergeFindings(collected, known, accepted);
    const about = await advisories(merged);
    return merged.map((f) => {
      const pkg = installed.get(f.componentId);
      return withFix(f, pkg?.version ?? null, pkg?.purl ?? null, about(f));
    });
  }
}
