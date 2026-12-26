import { sql } from "drizzle-orm";
import type { Database } from "../../db/client.js";
import type { Logger } from "../ingestion/ingestion.service.js";
import type { SettingsService } from "../settings/settings.service.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { normalizePackageName } from "./matching.js";
import { onlyInRepositories } from "../repositories/packages/only.js";

/**
 * Malware the vulnerability scanners report, moved to Malicious Packages.
 *
 * Grype, Trivy and OSV report malware as ordinary vulnerabilities: GitHub's malware advisories
 * ("Embedded malware in coa"), the OpenSSF reports OSV ships, and CVEs for hijacked releases.
 * Two structured markers say an advisory is malware, and nothing else is used:
 *
 *  - a `MAL-` id or alias: the OpenSSF malicious-packages feed has it;
 *  - a link to an OpenSSF report file (`github.com/ossf/malicious-packages/.../osv/malicious/
 *    .../MAL-2026-20433.json`): GitHub's newest malware advisories reach Grype with that link
 *    before any other marker;
 *  - weakness CWE-506 "Embedded Malicious Code", or one of its kinds (CWE-507 to CWE-512).
 *
 * Words in the summary are never used: hundreds of real vulnerabilities say "a malicious peer"
 * or "a malicious image". Grype drops the weakness from GitHub's records, so the CWE marker
 * comes from Trivy or OSV.
 *
 * Each such finding becomes a `component_malicious` row (source `scanner`) that remembers the
 * finding, which is what takes it out of every vulnerability list and count. A finding whose
 * advisory names a live OpenSSF report is filed under that report; otherwise the advisory
 * becomes a report of its own (origin `scanner`). Recomputed in full each run: the advisories
 * with a marker are a few hundred, so one statement finds them.
 */

/**
 * Who published the advisory, in the feed's words: GitHub's malware advisories are the feed's
 * `ghsa-malware` reporter too, so the evidence reads the same for both.
 */
export function reporterOf(id: string): string[] {
  if (id.startsWith("GHSA-")) return ["ghsa-malware"];
  if (id.startsWith("CVE-")) return ["nvd"];
  if (id.startsWith("MAL-")) return ["ossf-malicious-packages"];
  return ["vulnerability-scanner"];
}

export const MALWARE_CWES = ["CWE-506", "CWE-507", "CWE-508", "CWE-509", "CWE-510", "CWE-511", "CWE-512"];

/** Where OpenSSF keeps its report files; a link into it names the report. */
const OSSF_REPORT_LINK = "https://github.com/ossf/malicious-packages/%/osv/malicious/%";

/** Over `v`: the advisory carries a malware marker. */
export const MALWARE_MARKER = sql`(
  v.id LIKE 'MAL-%'
  OR v.cwes && ${sql.param(MALWARE_CWES)}::text[]
  OR EXISTS (SELECT 1 FROM unnest(v.aliases) mal_alias WHERE mal_alias LIKE 'MAL-%')
  OR EXISTS (SELECT 1 FROM unnest(v.urls) mal_url WHERE mal_url LIKE ${OSSF_REPORT_LINK})
)`;

interface MarkedFinding {
  component_id: number | string;
  vulnerability_id: string;
  report_id: string;
  name: string;
  version: string | null;
  ecosystem: string;
  summary: string | null;
  description: string | null;
  data_source: string | null;
  aliases: string[] | null;
  own: boolean;
  /** Only a repository has the package. */
  repository: boolean;
}

export interface ScannerMalwareResult {
  added: number;
  removed: number;
}

export class ScannerMaliciousService {
  constructor(private readonly deps: { db: Database; settings: SettingsService; logger: Logger }) {}

  private last: Promise<unknown> = Promise.resolve();
  private queued: Promise<ScannerMalwareResult> | null = null;

  /**
   * Detection on: bring `scanner` rows in line with the findings. Off: remove them.
   *
   * One at a time: the local scanners and Xray can both have just stored a batch, and a run that
   * read the findings earlier would delete what the other one added. Callers that come while one
   * is running share the next, which reads the findings after all of them stored theirs.
   */
  run(): Promise<ScannerMalwareResult> {
    if (this.queued) return this.queued;
    const next = this.last.then(() => {
      this.queued = null;
      return this.runNow();
    });
    this.queued = next;
    this.last = next.catch(() => undefined);
    return next;
  }

  private async runNow(): Promise<ScannerMalwareResult> {
    const settings = await this.deps.settings.getMaliciousSettings();
    if (!settings.enabled) return this.clear();
    return this.reconcile();
  }

  async reconcile(): Promise<ScannerMalwareResult> {
    const found = rowsOf(
      await this.deps.db.execute<Row<MarkedFinding>>(sql`
        -- Reports are looked up by id, from the ids an advisory names: the other way round reads
        -- every OpenSSF report (over 200,000) once for each marked advisory.
        WITH marked AS (
          SELECT v.id, v.summary, v.description, v.data_source, v.aliases,
                 (SELECT ossf.id
                    FROM (SELECT v.id AS named
                          UNION SELECT unnest(v.aliases)
                          UNION SELECT substring(u FROM '/(MAL-[0-9]+-[0-9]+)[.]json$') FROM unnest(v.urls) u
                                 WHERE u LIKE ${OSSF_REPORT_LINK}) ids
                    JOIN malicious_package ossf ON ossf.id = ids.named
                   WHERE ossf.origin = 'ossf' AND ossf.withdrawn_at IS NULL
                   ORDER BY ossf.id LIMIT 1) AS ossf_id
          FROM vulnerability v
          WHERE ${MALWARE_MARKER}
        )
        SELECT cv.component_id, m.id AS vulnerability_id, coalesce(m.ossf_id, m.id) AS report_id,
               c.name, c.version, c.ecosystem, m.summary, m.description, m.data_source, m.aliases,
               (m.ossf_id IS NULL) AS own, ${onlyInRepositories(sql`c.id`)} AS repository
        FROM marked m
        JOIN component_vulnerability cv ON cv.vulnerability_id = m.id
        JOIN component c ON c.id = cv.component_id
        ORDER BY m.id, c.name, c.version
      `),
    ).map((r) => ({ ...r, component_id: Number(r.component_id) }));

    return this.deps.db.transaction(async (tx) => {
      // Reports of their own, for advisories no live OpenSSF report covers. Never touches a
      // row another source owns (the WHERE on the update).
      const own = new Map<string, MarkedFinding[]>();
      for (const f of found) {
        if (!f.own) continue;
        const list = own.get(f.report_id);
        if (list) list.push(f);
        else own.set(f.report_id, [f]);
      }
      // A report projects see names only what projects have.
      for (const [id, list] of own) if (list.some((f) => !f.repository)) own.set(id, list.filter((f) => !f.repository));
      for (const [id, list] of own) {
        const first = list[0]!;
        const ecosystem = first.ecosystem.toLowerCase();
        const versions = [...new Set(list.map((f) => f.version).filter((v): v is string => !!v))].sort();
        await tx.execute(sql`
          INSERT INTO malicious_package (
            id, origin, ecosystem, package_name, normalized_name, summary, details, match_mode,
            affected_versions, aliases, sources, reference_url, withdrawn_at
          ) VALUES (
            ${id}, 'scanner', ${ecosystem}, ${first.name}, ${normalizePackageName(ecosystem, first.name)},
            ${first.summary ?? first.description}, ${first.description}, 'exact_versions',
            ${sql.param(versions)}::text[], ${sql.param(first.aliases ?? [])}::text[],
            ${sql.param(reporterOf(id))}::text[], ${first.data_source}, NULL
          )
          ON CONFLICT (id) DO UPDATE SET
            summary = excluded.summary,
            details = excluded.details,
            affected_versions = excluded.affected_versions,
            aliases = excluded.aliases,
            reference_url = excluded.reference_url,
            sources = excluded.sources,
            withdrawn_at = NULL,
            updated_at = now()
          WHERE malicious_package.origin = 'scanner'
        `);
      }
      // Reports with no finding left (the marker went, or the package left every build).
      await tx.execute(sql`
        UPDATE malicious_package SET withdrawn_at = now(), updated_at = now()
        WHERE origin = 'scanner' AND withdrawn_at IS NULL
          AND NOT (id = ANY(${sql.param([...own.keys()])}::text[]))
      `);

      // One row per package and report, with every advisory it was reported under: GitHub can
      // file one OpenSSF report twice (GHSA-wgv7 and GHSA-xqj6 are both MAL-2026-11203).
      const rowsByKey = new Map<string, { componentId: number; reportId: string; advisories: string[] }>();
      for (const f of found) {
        const key = `${f.component_id}|${f.report_id}`;
        const row = rowsByKey.get(key);
        if (row) {
          if (!row.advisories.includes(f.vulnerability_id)) row.advisories.push(f.vulnerability_id);
        } else rowsByKey.set(key, { componentId: Number(f.component_id), reportId: f.report_id, advisories: [f.vulnerability_id] });
      }
      const rows = [...rowsByKey.values()];

      let added = 0;
      for (let i = 0; i < rows.length; i += 1000) {
        const values = rows
          .slice(i, i + 1000)
          .map((r) => sql`(${r.componentId}::bigint, ${r.reportId}, 'exact_versions', 'scanner', ${sql.param(r.advisories.sort())}::text[])`);
        const inserted = await tx.execute<Row<{ inserted: boolean }>>(sql`
          INSERT INTO component_malicious (component_id, malicious_package_id, match_mode, source, vulnerability_ids)
          VALUES ${sql.join(values, sql`, `)}
          ON CONFLICT (component_id, malicious_package_id, source) DO UPDATE SET vulnerability_ids = excluded.vulnerability_ids
          RETURNING (xmax = 0) AS inserted
        `);
        added += rowsOf(inserted).filter((r) => r.inserted).length;
      }

      const keep = rows.map((r) => sql`(${r.componentId}::bigint, ${r.reportId})`);
      const gone = await tx.execute<Row<{ component_id: number }>>(sql`
        DELETE FROM component_malicious cm
        WHERE cm.source = 'scanner'
          ${keep.length > 0 ? sql`AND (cm.component_id, cm.malicious_package_id) NOT IN (VALUES ${sql.join(keep, sql`, `)})` : sql``}
        RETURNING cm.component_id
      `);
      const removed = rowsOf(gone).length;
      if (added > 0 || removed > 0) {
        this.deps.logger.info({ added, removed }, "malware reported by the vulnerability scanners: findings updated");
      }
      return { added, removed };
    });
  }

  /** Detection switched off: the findings go back to the vulnerability lists. */
  async clear(): Promise<ScannerMalwareResult> {
    return this.deps.db.transaction(async (tx) => {
      const gone = await tx.execute<Row<{ component_id: number }>>(sql`
        DELETE FROM component_malicious WHERE source = 'scanner' RETURNING component_id
      `);
      await tx.execute(sql`
        UPDATE malicious_package SET withdrawn_at = now(), updated_at = now()
        WHERE origin = 'scanner' AND withdrawn_at IS NULL
      `);
      return { added: 0, removed: rowsOf(gone).length };
    });
  }
}
