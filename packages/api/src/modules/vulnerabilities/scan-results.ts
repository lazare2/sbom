import { sql } from "drizzle-orm";
import type { VulnScanner } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { ScanResultStore, StoredScanResult } from "../../services/scanner/composite.js";
import type { ParsedFinding } from "../../services/scanner/grype-output.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";

/** Rows per insert: each carries a package's findings as JSON, so keep statements moderate. */
const WRITE_CHUNK = 500;
const READ_TEXT_CHUNK = 5000;

/** A finding as stored: without the package and scanner (the key) or the advisory's text. */
type StoredFinding = Omit<ParsedFinding, "componentId" | "source" | "description" | "summary" | "urls">;

interface DatedText {
  value: string | null;
  at: string;
}
interface AdvisoryText {
  scanner: string;
  id: string;
  description: DatedText;
  summary: DatedText;
  urls: string[];
}

/*
  One scanner can word one advisory differently for two packages, and answers arrive in any order.
  The text from the newest database wins, then the longest, and a missing one never replaces a
  known one. The same rule twice: within one write here, against what is stored in SQL.
*/
function betterText(a: DatedText, b: DatedText): DatedText {
  if (a.value === null || b.value === null) return a.value === null ? b : a;
  if (a.at !== b.at) return a.at > b.at ? a : b;
  const [n, m] = [[...a.value].length, [...b.value].length];
  return n > m || (n === m && a.value > b.value) ? a : b;
}

function replacesText(column: "description" | "summary") {
  const c = sql.raw(column);
  const at = sql.raw(`${column}_built_at`);
  return sql`(EXCLUDED.${c} IS NOT NULL AND (t.${c} IS NULL
    OR (EXCLUDED.${at}, length(EXCLUDED.${c}), EXCLUDED.${c} COLLATE "C") > (coalesce(t.${at}, '-infinity'), length(t.${c}), t.${c} COLLATE "C")))`;
}

/** Each scanner's own answers per package, in `component_scan_result`. */
export function scanResultStore(db: Database): ScanResultStore {
  return {
    async read(componentIds, scanners) {
      if (componentIds.length === 0 || scanners.length === 0) return [];
      const rows = await db.execute<
        Row<{ component_id: number | string; scanner: VulnScanner; db_built_at: Date | string; rules: string; skipped: boolean; findings: unknown }>
      >(sql`
        SELECT component_id, scanner, db_built_at, rules, skipped, findings
        FROM component_scan_result
        WHERE component_id = ANY(${sql.param([...componentIds])}::bigint[])
          AND scanner = ANY(${sql.param([...scanners])}::text[])
      `);
      const answers = rowsOf(rows).map((r) => ({
        r,
        raw: ((typeof r.findings === "string" ? JSON.parse(r.findings) : r.findings) ?? []) as StoredFinding[],
      }));

      // The advisories' text, kept once per scanner and advisory.
      const keys = new Set<string>();
      for (const { r, raw } of answers) for (const f of raw) keys.add(`${r.scanner}\u0000${f.vulnerabilityId}`);
      const text = new Map<string, { description: string | null; summary: string | null; urls: string[] }>();
      const wanted = [...keys].map((k) => k.split("\u0000") as [string, string]);
      for (let i = 0; i < wanted.length; i += READ_TEXT_CHUNK) {
        const part = wanted.slice(i, i + READ_TEXT_CHUNK);
        const found = await db.execute<Row<{ scanner: string; vulnerability_id: string; description: string | null; summary: string | null; urls: string[] | null }>>(sql`
          SELECT t.scanner, t.vulnerability_id, t.description, t.summary, t.urls
          FROM scanner_advisory_text t
          JOIN unnest(${sql.param(part.map((w) => w[0]))}::text[], ${sql.param(part.map((w) => w[1]))}::text[]) AS w(scanner, id)
            ON t.scanner = w.scanner AND t.vulnerability_id = w.id
        `);
        for (const t of rowsOf(found)) {
          text.set(`${t.scanner}\u0000${t.vulnerability_id}`, { description: t.description, summary: t.summary, urls: t.urls ?? [] });
        }
      }

      return answers.map(({ r, raw }): StoredScanResult => {
        const componentId = Number(r.component_id);
        return {
          componentId,
          scanner: r.scanner,
          dbBuiltAt: new Date(r.db_built_at),
          rules: r.rules,
          skipped: r.skipped,
          findings: raw.map((f) => {
            const t = text.get(`${r.scanner}\u0000${f.vulnerabilityId}`);
            return { ...f, description: t?.description ?? null, summary: t?.summary ?? null, urls: t?.urls ?? [], componentId, source: r.scanner } as ParsedFinding;
          }),
        };
      });
    },

    async write(results) {
      // Each advisory's text once per scanner, then the answers without it.
      const text = new Map<string, AdvisoryText>();
      for (const r of results) {
        for (const f of r.findings) {
          const key = `${r.scanner}\u0000${f.vulnerabilityId}`;
          const at = r.dbBuiltAt.toISOString();
          const next = { scanner: r.scanner, id: f.vulnerabilityId, description: { value: f.description, at }, summary: { value: f.summary, at }, urls: f.urls };
          const kept = text.get(key);
          text.set(key, kept
            ? { ...next, description: betterText(kept.description, next.description), summary: betterText(kept.summary, next.summary), urls: [...new Set([...kept.urls, ...next.urls])] }
            : next);
        }
      }
      const texts = [...text.values()];
      for (let i = 0; i < texts.length; i += WRITE_CHUNK) {
        const values = texts.slice(i, i + WRITE_CHUNK).map(
          (t) => sql`(${t.scanner}, ${t.id}, ${t.description.value}, ${t.description.at}::timestamptz, ${t.summary.value}, ${t.summary.at}::timestamptz, ${sql.param(t.urls)}::text[], now())`,
        );
        await db.execute(sql`
          INSERT INTO scanner_advisory_text AS t (scanner, vulnerability_id, description, description_built_at, summary, summary_built_at, urls, updated_at)
          VALUES ${sql.join(values, sql`, `)}
          ON CONFLICT (scanner, vulnerability_id) DO UPDATE SET
            description = CASE WHEN ${replacesText("description")} THEN EXCLUDED.description ELSE t.description END,
            description_built_at = CASE WHEN ${replacesText("description")} THEN EXCLUDED.description_built_at ELSE t.description_built_at END,
            summary = CASE WHEN ${replacesText("summary")} THEN EXCLUDED.summary ELSE t.summary END,
            summary_built_at = CASE WHEN ${replacesText("summary")} THEN EXCLUDED.summary_built_at ELSE t.summary_built_at END,
            urls = coalesce((SELECT array_agg(DISTINCT u ORDER BY u) FROM unnest(t.urls || EXCLUDED.urls) AS u), '{}'::text[]),
            updated_at = EXCLUDED.updated_at
        `);
      }

      for (let i = 0; i < results.length; i += WRITE_CHUNK) {
        const values = results.slice(i, i + WRITE_CHUNK).map((r) => {
          // The key carries the package and the scanner, and the text is kept apart.
          const findings: StoredFinding[] = r.findings.map(
            ({ componentId: _c, source: _s, description: _d, summary: _m, urls: _u, ...rest }) => rest,
          );
          return sql`(${r.componentId}, ${r.scanner}, ${r.dbBuiltAt.toISOString()}::timestamptz, ${r.rules}, ${JSON.stringify(findings)}::jsonb, ${r.skipped === true}, now())`;
        });
        await db.execute(sql`
          INSERT INTO component_scan_result (component_id, scanner, db_built_at, rules, findings, skipped, checked_at)
          VALUES ${sql.join(values, sql`, `)}
          ON CONFLICT (component_id, scanner) DO UPDATE SET
            db_built_at = EXCLUDED.db_built_at,
            rules = EXCLUDED.rules,
            findings = EXCLUDED.findings,
            skipped = EXCLUDED.skipped,
            checked_at = EXCLUDED.checked_at
        `);
      }
    },
  };
}
