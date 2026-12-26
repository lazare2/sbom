import { sql } from "drizzle-orm";
import type { XrayMaliciousStatus } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { Logger } from "../ingestion/ingestion.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { XrayClient, XrayError, type XrayCredentials, type XrayIssueRecord } from "../../services/scanner/xray-client.js";
import { normalizePackageName } from "./matching.js";
import { ofBuilds } from "../repositories/packages/only.js";

/**
 * Packages JFrog Xray identifies as malicious, as a second source next to the OpenSSF feed.
 *
 * The vulnerability sweep already asks Xray about every package it can name, and a malicious
 * package comes back like any other issue: an `XRAY-` id and a severity, no marker. JFrog's
 * documented marker is the `malicious_package` field of the full issue record
 * (`GET /xray/api/v2/events/{id}`), so this service:
 *
 *  1. collects the Xray issue ids the sweep stored (the scanner's own id, and `XRAY-` aliases),
 *  2. looks each one up once, a few at a time, and keeps the verdict in `xray_issue`, looking it
 *     up again after a week because JFrog can re-classify an issue,
 *  3. turns every issue flagged `"True"` into a report (`malicious_package`, origin `xray`) and
 *     a finding on each package Xray reported it for (`component_malicious`, source `xray`).
 *
 * No package is looked up a second time: only issues. The words in a summary ("malicious",
 * "backdoor") are never used: JFrog does not document them as a signal, and in testing they
 * missed a real backdoor and matched packages JFrog does not flag.
 *
 * Only this service writes `xray` rows, and it never touches the feed's. When Xray cannot be
 * reached, nothing is removed: findings stay until Xray answers again.
 */

/** Issue records are looked up again after this long: JFrog can re-classify an issue. */
export const XRAY_ISSUE_REFRESH_DAYS = 7;
/** One run stops starting new lookups after this long; the next tick carries on. */
const RUN_BUDGET_MS = 10 * 60_000;
/** Between runs when nothing is waiting. A run with lookups left is followed at once. */
const IDLE_INTERVAL_MS = 30 * 60_000;
const RETRY_DELAYS_MS = [2_000, 4_000, 8_000];

export interface XrayIssueSource {
  issue(id: string): Promise<XrayIssueRecord | null>;
}

interface Pair {
  component_id: number;
  issue_id: string;
  vulnerability_id: string;
  via: "own" | "alias";
  name: string;
  version: string | null;
  ecosystem: string;
  purl: string | null;
}

export class XrayMaliciousService {
  private lastRun: XrayMaliciousStatus["lastRun"] = null;
  private nextRunAt = 0;
  private requested = false;

  constructor(
    private readonly deps: {
      db: Database;
      settings: SettingsService;
      logger: Logger;
      caDir?: string | null;
      /** Tests pass their own; otherwise an Xray client from the stored connection. */
      source?: (credentials: XrayCredentials) => XrayIssueSource;
      now?: () => number;
      sleep?: (ms: number) => Promise<void>;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  /** Ask for a run at the next tick (after a sweep batch, detection switched on, or Check now). */
  request(): void {
    this.requested = true;
  }

  /** Detection on, and Xray switched on with a connection: one switch turns on every source. */
  async isActive(): Promise<boolean> {
    const settings = await this.deps.settings.getMaliciousSettings();
    if (!settings.enabled) return false;
    return (await this.blockedBy()).reason === null;
  }

  /** Why the check cannot run although ticked, or null when it can. */
  private async blockedBy(): Promise<{ reason: string | null; credentials: XrayCredentials | null }> {
    const scanners = await this.deps.settings.vulnScanners();
    if (!scanners.xray) {
      return { reason: "JFrog Xray is not switched on under Vulnerability Scanning.", credentials: null };
    }
    const credentials = await this.deps.settings.xrayCredentials();
    if (!credentials) {
      return { reason: "No working Xray connection is saved under Vulnerability Scanning.", credentials: null };
    }
    return { reason: null, credentials };
  }

  /**
   * Called by the malicious worker every minute; runs when due. Returns whether findings
   * changed, so the vulnerability figures can be recounted.
   *
   * Detection off, or Xray switched off as a scanner: Xray's findings are removed (they go
   * back to the vulnerability lists). Xray on but no connection: kept, as for an outage.
   */
  async tick(): Promise<boolean> {
    const settings = await this.deps.settings.getMaliciousSettings();
    const scanners = await this.deps.settings.vulnScanners();
    if (!settings.enabled || !scanners.xray) {
      this.requested = false;
      return (await this.clear()) > 0;
    }
    if (!this.requested && this.now() < this.nextRunAt) return false;
    this.requested = false;
    const { waiting, changed } = await this.run();
    this.nextRunAt = this.now() + (waiting > 0 ? 0 : IDLE_INTERVAL_MS);
    return changed;
  }

  /** One run: how many issue ids are still waiting, and whether findings changed. */
  async run(): Promise<{ waiting: number; changed: boolean }> {
    const { reason, credentials } = await this.blockedBy();
    if (reason || !credentials) {
      this.lastRun = { at: new Date(this.now()).toISOString(), looked: 0, flagged: 0, findingsAdded: 0, findingsRemoved: 0, error: reason };
      return { waiting: 0, changed: false };
    }

    const source =
      this.deps.source?.(credentials) ?? new XrayClient(credentials, { caDir: this.deps.caDir ?? null });
    const parallel = await this.deps.settings.xrayParallelRequests();

    let looked = 0;
    let error: string | null = null;
    try {
      looked = await this.lookUp(source, parallel);
    } catch (err) {
      // Could not ask (credentials, network): keep every finding as it is and say why.
      error = err instanceof Error ? err.message : String(err);
      this.deps.logger.warn({ err: error }, "Xray malicious-package lookups stopped");
    }

    let added = 0;
    let removed = 0;
    if (error === null) {
      ({ added, removed } = await this.reconcile());
    }

    const flagged = await this.count(sql`SELECT count(*)::int AS n FROM xray_issue WHERE malicious AND status = 'ok'`);
    this.lastRun = { at: new Date(this.now()).toISOString(), looked, flagged, findingsAdded: added, findingsRemoved: removed, error };
    if (added > 0 || removed > 0) {
      this.deps.logger.info({ looked, flagged, added, removed }, "Xray malicious-package findings updated");
    }
    return { waiting: error === null ? await this.waitingCount() : 0, changed: added > 0 || removed > 0 };
  }

  // -------------------------------------------------------------------------
  // 1-2. Issue ids, and their verdicts
  // -------------------------------------------------------------------------

  /**
   * Every Xray issue id the sweep stored, with the package it was reported for.
   *
   * `own`: the id Xray itself gave for this package's finding (`source_details`, scanner xray).
   * `alias`: an `XRAY-` alias of the finding's advisory, which is how an issue with a CVE is
   * reached; an advisory row is shared between packages, so those are checked by name.
   */
  private pairsSql(onlyIds: readonly string[] | null) {
    const filter = onlyIds === null ? sql`TRUE` : sql`t.issue_id = ANY(${sql.param([...onlyIds])}::text[])`;
    return sql`
      WITH xr AS (
        SELECT cv.component_id, cv.vulnerability_id, sd->>'advisoryId' AS own
        FROM component_vulnerability cv
        CROSS JOIN LATERAL jsonb_array_elements(cv.source_details) sd
        WHERE 'xray' = ANY(cv.found_by) AND sd->>'scanner' = 'xray'
      ),
      t AS (
        SELECT xr.component_id, xr.vulnerability_id, xr.own AS issue_id, 'own' AS via FROM xr WHERE xr.own LIKE 'XRAY-%'
        UNION
        SELECT xr.component_id, xr.vulnerability_id, a AS issue_id, 'alias' AS via
        FROM xr JOIN vulnerability v ON v.id = xr.vulnerability_id
        CROSS JOIN LATERAL unnest(v.aliases) a
        WHERE a LIKE 'XRAY-%' AND a IS DISTINCT FROM xr.own
      )
      SELECT t.component_id, t.vulnerability_id, t.issue_id, t.via, c.name, c.version, c.ecosystem, c.purl
      FROM t JOIN component c ON c.id = t.component_id
      WHERE ${filter}
    `;
  }

  /** Ids never looked up, or looked up more than a week ago: never-seen first, then oldest. */
  private async waiting(): Promise<string[]> {
    const rows = await this.deps.db.execute<Row<{ issue_id: string }>>(sql`
      WITH ids AS (SELECT DISTINCT p.issue_id FROM (${this.pairsSql(null)}) p)
      SELECT ids.issue_id
      FROM ids LEFT JOIN xray_issue xi ON xi.id = ids.issue_id
      WHERE xi.id IS NULL OR xi.fetched_at < now() - make_interval(days => ${XRAY_ISSUE_REFRESH_DAYS})
      ORDER BY xi.fetched_at NULLS FIRST, ids.issue_id
    `);
    return rowsOf(rows).map((r) => r.issue_id);
  }

  private async waitingCount(): Promise<number> {
    return (await this.waiting()).length;
  }

  private async count(query: ReturnType<typeof sql>): Promise<number> {
    const rows = await this.deps.db.execute<Row<{ n: number }>>(query);
    return Number(rowsOf(rows)[0]?.n ?? 0);
  }

  /** Looks up waiting ids, `parallel` at a time, until none are left or the budget is spent. */
  private async lookUp(source: XrayIssueSource, parallel: number): Promise<number> {
    const started = this.now();
    const all = await this.waiting();
    let looked = 0;
    for (let offset = 0; offset < all.length; offset += 200) {
      if (this.now() - started > RUN_BUDGET_MS) break;
      const ids = all.slice(offset, offset + 200);

      let next = 0;
      const records: Array<{ id: string; record: XrayIssueRecord | null }> = [];
      const worker = async () => {
        while (next < ids.length) {
          const id = ids[next++]!;
          records.push({ id, record: await this.withRetry(() => source.issue(id)) });
        }
      };
      await Promise.all(Array.from({ length: Math.max(1, parallel) }, worker));
      await this.store(records);
      looked += records.length;
    }
    return looked;
  }

  /** Retries what may pass (too many requests, a server error, a timeout); throws the rest. */
  private async withRetry<T>(call: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await call();
      } catch (err) {
        const retryable =
          err instanceof XrayError &&
          (err.code === "timeout" || err.code === "network_error" || err.code === "ECONNRESET" ||
            (err.code === "http_error" && (err.status === 429 || (err.status ?? 0) >= 500)));
        if (!retryable || attempt >= RETRY_DELAYS_MS.length) throw err;
        await (this.deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))))(RETRY_DELAYS_MS[attempt]!);
      }
    }
  }

  private async store(records: ReadonlyArray<{ id: string; record: XrayIssueRecord | null }>): Promise<void> {
    if (records.length === 0) return;
    const values = records.map(({ id, record: r }) =>
      r === null
        ? sql`(${id}, false, 'not_found', NULL::int, NULL, NULL, NULL, NULL, '{}'::text[], '{}'::text[], '{}'::text[], '{}'::text[], NULL::timestamptz, NULL::timestamptz)`
        : sql`(${id}, ${r.malicious}, 'ok', ${r.issueKind}::int, ${r.summary}, ${r.description}, ${r.severity}, ${r.packageType},
            ${sql.param(r.packageNames)}::text[], ${sql.param(r.vulnerableVersions)}::text[], ${sql.param(r.references)}::text[],
            ${sql.param(r.sourceIds)}::text[], ${r.createdAt?.toISOString() ?? null}::timestamptz, ${r.modifiedAt?.toISOString() ?? null}::timestamptz)`,
    );
    await this.deps.db.execute(sql`
      INSERT INTO xray_issue (
        id, malicious, status, issue_kind, summary, description, severity, package_type,
        package_names, vulnerable_versions, "references", source_ids, created_at, modified_at
      )
      VALUES ${sql.join(values, sql`, `)}
      ON CONFLICT (id) DO UPDATE SET
        malicious = excluded.malicious,
        status = excluded.status,
        issue_kind = excluded.issue_kind,
        summary = excluded.summary,
        description = excluded.description,
        severity = excluded.severity,
        package_type = excluded.package_type,
        package_names = excluded.package_names,
        vulnerable_versions = excluded.vulnerable_versions,
        "references" = excluded."references",
        source_ids = excluded.source_ids,
        created_at = excluded.created_at,
        modified_at = excluded.modified_at,
        fetched_at = now()
    `);
  }

  // -------------------------------------------------------------------------
  // 3. Reports and findings
  // -------------------------------------------------------------------------

  /** Brings `xray` reports and findings in line with the verdicts. Never touches `ossf` rows. */
  async reconcile(): Promise<{ added: number; removed: number }> {
    const flaggedRows = await this.deps.db.execute<Row<XrayIssueRow>>(sql`
      SELECT id, summary, description, package_names, "references", created_at, modified_at
      FROM xray_issue WHERE malicious AND status = 'ok'
    `);
    const flagged = new Map(rowsOf(flaggedRows).map((r) => [r.id, r]));

    const keep: Pair[] = [];
    if (flagged.size > 0) {
      const pairRows = await this.deps.db.execute<Row<Pair>>(this.pairsSql([...flagged.keys()]));
      for (const pair of rowsOf(pairRows)) {
        const issue = flagged.get(pair.issue_id);
        if (!issue) continue;
        if (pair.via === "own" || namesMatch(issue.package_names ?? [], pair)) keep.push({ ...pair, component_id: Number(pair.component_id) });
      }
    }
    // One finding per package and issue (the key of component_malicious), with every advisory
    // it was reported under.
    const advisories = new Map<string, string[]>();
    for (let i = keep.length - 1; i >= 0; i--) {
      const key = `${keep[i]!.component_id}|${keep[i]!.issue_id}`;
      const list = advisories.get(key);
      if (list) {
        if (!list.includes(keep[i]!.vulnerability_id)) list.push(keep[i]!.vulnerability_id);
        keep.splice(i, 1);
      } else advisories.set(key, [keep[i]!.vulnerability_id]);
    }

    return this.deps.db.transaction(async (tx) => {
      // Reports: one per flagged issue that reaches a package. A report whose issue JFrog no
      // longer flags is withdrawn, never deleted (somebody may have acted on it).
      const byIssue = new Map<string, Pair[]>();
      for (const p of keep) {
        const list = byIssue.get(p.issue_id);
        if (list) list.push(p);
        else byIssue.set(p.issue_id, [p]);
      }
      for (const [id, pairs] of byIssue) {
        const issue = flagged.get(id)!;
        const first = pairs[0]!;
        const ecosystem = first.ecosystem.toLowerCase();
        const versions = [...new Set(pairs.map((p) => p.version).filter((v): v is string => !!v))].sort();
        await tx.execute(sql`
          INSERT INTO malicious_package (
            id, origin, ecosystem, package_name, normalized_name, summary, details, match_mode,
            affected_versions, aliases, sources, reference_url, published_at, modified_at, withdrawn_at
          ) VALUES (
            ${id}, 'xray', ${ecosystem}, ${first.name}, ${normalizePackageName(ecosystem, first.name)},
            ${issue.summary}, ${issue.description}, 'exact_versions', ${sql.param(versions)}::text[],
            '{}'::text[], ARRAY['jfrog-xray']::text[], ${issue.references?.[0] ?? null},
            ${toIso(issue.created_at)}::timestamptz, ${toIso(issue.modified_at)}::timestamptz, NULL
          )
          ON CONFLICT (id) DO UPDATE SET
            summary = excluded.summary,
            details = excluded.details,
            affected_versions = ARRAY(SELECT DISTINCT v FROM unnest(malicious_package.affected_versions || excluded.affected_versions) v ORDER BY v),
            reference_url = excluded.reference_url,
            modified_at = excluded.modified_at,
            withdrawn_at = NULL,
            updated_at = now()
          WHERE malicious_package.origin = 'xray'
        `);
      }
      await tx.execute(sql`
        UPDATE malicious_package mp SET withdrawn_at = now(), updated_at = now()
        WHERE mp.origin = 'xray' AND mp.withdrawn_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM xray_issue xi WHERE xi.id = mp.id AND xi.malicious AND xi.status = 'ok')
      `);

      // Findings: exactly the kept pairs.
      let added = 0;
      if (keep.length > 0) {
        const values = keep.map(
          (p) =>
            sql`(${p.component_id}::bigint, ${p.issue_id}, 'exact_versions', 'xray', ${sql.param((advisories.get(`${p.component_id}|${p.issue_id}`) ?? []).sort())}::text[])`,
        );
        const inserted = await tx.execute<Row<{ inserted: boolean }>>(sql`
          INSERT INTO component_malicious (component_id, malicious_package_id, match_mode, source, vulnerability_ids)
          VALUES ${sql.join(values, sql`, `)}
          ON CONFLICT (component_id, malicious_package_id, source) DO UPDATE SET vulnerability_ids = excluded.vulnerability_ids
          RETURNING (xmax = 0) AS inserted
        `);
        added = rowsOf(inserted).filter((r) => r.inserted).length;
      }
      const keepValues = keep.map((p) => sql`(${p.component_id}::bigint, ${p.issue_id})`);
      // Only packages Xray has answered for: a malware finding is never lost because nobody asked.
      const gone = await tx.execute<Row<{ component_id: number }>>(sql`
        DELETE FROM component_malicious cm
        WHERE cm.source = 'xray'
          AND EXISTS (
            SELECT 1 FROM component_scan_result r
            WHERE r.component_id = cm.component_id AND r.scanner = 'xray' AND NOT r.skipped
          )
          ${
            keepValues.length > 0
              ? sql`AND (cm.component_id, cm.malicious_package_id) NOT IN (VALUES ${sql.join(keepValues, sql`, `)})`
              : sql``
          }
        RETURNING cm.component_id
      `);
      return { added, removed: rowsOf(gone).length };
    });
  }

  /**
   * Detection or Xray was switched off: Xray's reports are withdrawn and its findings removed,
   * so no page or alert keeps showing them. The issue cache stays, so turning it on again is
   * quick. Returns how many findings went.
   */
  async clear(): Promise<number> {
    const live = await this.count(sql`
      SELECT (
        (SELECT count(*) FROM malicious_package WHERE origin = 'xray' AND withdrawn_at IS NULL) +
        (SELECT count(*) FROM component_malicious WHERE source = 'xray')
      )::int AS n
    `);
    if (live === 0) return 0;
    const removed = await this.deps.db.transaction(async (tx) => {
      const gone = await tx.execute<Row<{ component_id: number }>>(sql`
        DELETE FROM component_malicious WHERE source = 'xray' RETURNING component_id
      `);
      await tx.execute(sql`
        UPDATE malicious_package SET withdrawn_at = now(), updated_at = now()
        WHERE origin = 'xray' AND withdrawn_at IS NULL
      `);
      return rowsOf(gone).length;
    });
    this.deps.logger.info({ removed }, "Xray malicious-package check switched off: its findings were removed");
    return removed;
  }

  async status(): Promise<XrayMaliciousStatus> {
    const settings = await this.deps.settings.getMaliciousSettings();
    const { reason } = await this.blockedBy();
    const on = settings.enabled;
    const rows = await this.deps.db.execute<Row<{ known: number; flagged: number; findings: number }>>(sql`
      SELECT
        (SELECT count(*)::int FROM xray_issue) AS known,
        (SELECT count(*)::int FROM xray_issue WHERE malicious AND status = 'ok') AS flagged,
        (SELECT count(*)::int FROM component_malicious xf WHERE xf.source = 'xray' AND ${ofBuilds(sql`xf.component_id`)}) AS findings
    `);
    const row = rowsOf(rows)[0];
    return {
      enabled: on,
      blockedBy: on ? reason : null,
      issuesKnown: Number(row?.known ?? 0),
      issuesFlagged: Number(row?.flagged ?? 0),
      issuesWaiting: on && reason === null ? await this.waitingCount() : 0,
      findings: Number(row?.findings ?? 0),
      lastRun: this.lastRun,
    };
  }
}

interface XrayIssueRow {
  id: string;
  summary: string | null;
  description: string | null;
  package_names: string[] | null;
  references: string[] | null;
  created_at: Date | string | null;
  modified_at: Date | string | null;
}

function toIso(value: Date | string | null): string | null {
  if (value === null) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * Whether an issue reached through an advisory alias is about this package.
 *
 * Xray names a package `coa`, `org.apache.logging.log4j:log4j-core` or a Go module path; the
 * platform keeps the name, and the purl's namespace and name. Any of those agreeing (ignoring
 * case) is a match; nothing looser, because a malware finding on the wrong package would send
 * a team revoking keys for nothing.
 */
export function namesMatch(issueNames: readonly string[], pkg: { name: string; purl: string | null }): boolean {
  if (issueNames.length === 0) return false;
  const ours = new Set<string>([pkg.name.toLowerCase()]);
  const purl = pkg.purl?.startsWith("pkg:") ? pkg.purl.slice(4).split(/[?#]/)[0]!.split("@")[0]! : null;
  if (purl) {
    const parts = purl.split("/").slice(1).map((p) => decodeURIComponent(p).toLowerCase());
    if (parts.length > 0) {
      ours.add(parts[parts.length - 1]!);
      ours.add(parts.join("/"));
      ours.add(parts.join(":"));
    }
  }
  return issueNames.some((n) => ours.has(n.toLowerCase()));
}
