import { randomUUID } from "node:crypto";
import { sql } from "drizzle-orm";
import { osPackageEcosystems, type FixState } from "@sbom/shared";
import type { Database } from "../../db/client.js";
import { ADVISORY_RULE, byName, packageNameKey, type AdvisoryRecord, type AdvisoryStore } from "../../services/scanner/advisories.js";
import type { CveProduct, CveRecord } from "../../services/scanner/cve-records.js";
import { decideFix, NO_SOURCES, type FixDecision, type FixInput, type FixSources } from "../../services/scanner/decide-fix.js";
import { normalizeEcosystem, normalizePackageName } from "../malicious/matching.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { ofBuilds } from "../repositories/packages/only.js";
import type { SettingsService } from "../settings/settings.service.js";

/** OSV's advisories in the database, and the findings' fixes worked out again from them. */

const CHUNK = 200;
const READ_CHUNK = 5000;
/** Findings per turn: an upload's findings wait for one of these at most. */
const PAGE = 2000;
/** Left in the settings until every finding was worked out again, so a restart goes on with it. */
export const FIXES_MARK = "vulnerabilities.fixes";

type StoredAdvisory = AdvisoryRecord & { osvBuiltAt: Date };

interface AdvisoryRow {
  id: string;
  cves: string[] | null;
  published_at: Date | string | null;
  withdrawn_at: Date | string | null;
  affected: AdvisoryRecord["affected"] | string;
  complete: boolean;
  osv_built_at: Date | string;
}

const iso = (v: Date | string | null) => (v === null ? null : new Date(v).toISOString());
const fromRow = (r: AdvisoryRow): StoredAdvisory => ({
  id: r.id,
  cves: r.cves ?? [],
  publishedAt: iso(r.published_at),
  withdrawnAt: iso(r.withdrawn_at),
  affected: typeof r.affected === "string" ? (JSON.parse(r.affected) as AdvisoryRecord["affected"]) : r.affected,
  complete: r.complete,
  osvBuiltAt: new Date(r.osv_built_at),
});

export function advisoryStore(db: Database): AdvisoryStore {
  return {
    async write(advisories, osvBuiltAt) {
      const at = osvBuiltAt.toISOString();
      // In one order, so that two batches writing the same advisories do not wait for each other's rows.
      const sorted = [...new Map(advisories.map((a) => [a.id, a])).values()].sort((a, b) => (a.id < b.id ? -1 : 1));
      for (let i = 0; i < sorted.length; i += CHUNK) {
        const values = sorted.slice(i, i + CHUNK).map(
          (a) => sql`(${a.id}, ${sql.param(a.cves)}::text[], ${a.publishedAt}::timestamptz, ${a.withdrawnAt}::timestamptz, ${JSON.stringify(a.affected)}::jsonb, ${a.complete}::boolean, ${at}::timestamptz)`,
        );
        await db.execute(sql`
          INSERT INTO advisory_affected AS a (id, cves, published_at, withdrawn_at, affected, complete, osv_built_at)
          VALUES ${sql.join(values, sql`, `)}
          ON CONFLICT (id) DO UPDATE SET
            cves = EXCLUDED.cves, published_at = EXCLUDED.published_at, withdrawn_at = EXCLUDED.withdrawn_at,
            affected = EXCLUDED.affected, complete = EXCLUDED.complete, osv_built_at = EXCLUDED.osv_built_at
          WHERE a.osv_built_at < EXCLUDED.osv_built_at
             OR (a.osv_built_at = EXCLUDED.osv_built_at AND (a.affected, a.complete, a.cves) IS DISTINCT FROM (EXCLUDED.affected, EXCLUDED.complete, EXCLUDED.cves))
        `);
      }
    },

    async read(names) {
      const found: StoredAdvisory[] = [];
      for (let i = 0; i < names.length; i += READ_CHUNK) {
        const part = sql`${sql.param(names.slice(i, i + READ_CHUNK).map((n) => n.toUpperCase()))}::text[]`;
        const rows = await db.execute<Row<AdvisoryRow>>(sql`
          SELECT id, cves, published_at, withdrawn_at, affected, complete, osv_built_at FROM advisory_affected
          WHERE upper(id) = ANY(${part}) OR (cves && ${part} AND cardinality(cves) = 1)
        `);
        found.push(...rowsOf(rows).map(fromRow));
      }
      return byName(new Map(found.map((a) => [a.id, a])).values());
    },
  };
}

/** What the fixes are decided with now. Read in the same turn the answers are stored in. */
export async function readFixSources(db: Database, settings: SettingsService, advisories: Iterable<AdvisoryRecord>): Promise<FixSources> {
  const { otherPackages, cveRecords } = await settings.fixSources();
  if (!otherPackages && !cveRecords) return NO_SOURCES;
  const known = [...advisories];
  const records = cveRecords ? await readCveRecords(db, known.flatMap((a) => a.cves)) : NO_SOURCES.records;
  if (!otherPackages) return { ...NO_SOURCES, records };
  const names = new Map<string, { key: string; ecosystem: string; name: string }>();
  for (const a of known) {
    for (const p of a.affected) {
      const ecosystem = normalizeEcosystem(p.ecosystem);
      if (ecosystem !== null) names.set(packageNameKey(p), { key: packageNameKey(p), ecosystem, name: normalizePackageName(ecosystem, p.name) });
    }
  }
  const wanted = [...names.values()];
  const malicious = new Set<string>();
  for (let i = 0; i < wanted.length; i += READ_CHUNK) {
    const part = wanted.slice(i, i + READ_CHUNK);
    const rows = await db.execute<Row<{ key: string }>>(sql`
      SELECT w.key FROM unnest(${sql.param(part.map((w) => w.key))}::text[], ${sql.param(part.map((w) => w.ecosystem))}::text[], ${sql.param(part.map((w) => w.name))}::text[]) AS w(key, ecosystem, name)
      WHERE EXISTS (SELECT 1 FROM malicious_package m WHERE m.ecosystem = w.ecosystem AND m.normalized_name = w.name AND m.withdrawn_at IS NULL)
    `);
    for (const r of rowsOf(rows)) malicious.add(r.key);
  }
  return { ...NO_SOURCES, otherPackages, malicious, records };
}

/** The records in use. A load replaces them all in one transaction (`cve-records/cve-record.service.ts`). */
async function readCveRecords(db: Database, cves: readonly string[]): Promise<Map<string, CveRecord>> {
  const found = new Map<string, CveRecord>();
  const wanted = [...new Set(cves)];
  for (let i = 0; i < wanted.length; i += READ_CHUNK) {
    const rows = await db.execute<Row<{ cve_id: string; published_at: Date | string | null; updated_at: Date | string | null; issuer: string | null; products: CveProduct[] | string }>>(sql`
      SELECT cve_id, published_at, updated_at, issuer, products FROM cve_record WHERE cve_id = ANY(${sql.param(wanted.slice(i, i + READ_CHUNK))}::text[])
    `);
    for (const r of rowsOf(rows)) {
      const products = typeof r.products === "string" ? (JSON.parse(r.products) as CveProduct[]) : r.products;
      found.set(r.cve_id, { id: r.cve_id, publishedAt: iso(r.published_at), updatedAt: iso(r.updated_at), issuer: r.issuer, products });
    }
  }
  return found;
}

/** The columns of a finding's fix, as they are stored. */
export interface FixColumns {
  state: FixState;
  versions: string[];
  baseState: FixState | null;
  baseVersions: string[] | null;
  textVersion: string | null;
  advisoryIds: string[] | null;
  decision: Pick<FixDecision, "answer" | "boundaries" | "ranges" | "details">;
}

export function fixColumns(input: FixInput, sources: FixSources): FixColumns {
  const { state, versions, ...decision } = decideFix(input, sources);
  return {
    state, versions,
    baseState: input.base.state, baseVersions: [...input.base.versions], textVersion: input.described,
    advisoryIds: input.advisories.map((a) => a.id),
    decision,
  };
}

const list = (v: readonly string[] | null) => sql`${v === null ? null : sql.param([...v])}::text[]`;
const json = (v: unknown) => sql`${v === null ? null : JSON.stringify(v)}::jsonb`;

/** In the order `fix_answer, fix_details, fix_boundaries, fix_ranges`. */
export const decisionValues = (d: FixColumns["decision"]) => [sql`${d.answer}`, json(d.details), list(d.boundaries), json(d.ranges)];
export const textArray = list;

/**
 * One page of findings, after `after`. The next `after`, or null at the end. Findings with a scanner's
 * fix are among them: their version stays, but what it is measured against can change.
 */
export async function workOutPage(
  db: Database,
  settings: SettingsService,
  after: { component: number; advisory: string } | null,
  /** Only findings about CVE records that a load changed. */
  onlyChangedRecords = false,
): Promise<{ next: { component: number; advisory: string } | null; changed: number }> {
  const rows = rowsOf(
    await db.execute<Row<{
      component_id: number | string; vulnerability_id: string; version: string | null; purl: string | null;
      base_fix_state: FixState; base_fix_versions: string[] | null; text_fix_version: string | null; advisory_ids: string[] | null;
      fix_state: FixState; fix_versions: string[]; fix_answer: string | null; fix_details: unknown; fix_boundaries: string[] | null; fix_ranges: unknown;
    }>>(sql`
      SELECT cv.component_id, cv.vulnerability_id, c.version, c.purl, cv.base_fix_state, cv.base_fix_versions, cv.text_fix_version, cv.advisory_ids,
             cv.fix_state, cv.fix_versions, cv.fix_answer, cv.fix_details, cv.fix_boundaries, cv.fix_ranges
      FROM component_vulnerability cv JOIN component c ON c.id = cv.component_id
      WHERE cv.base_fix_state IS NOT NULL AND cv.base_fix_state <> 'wont-fix'
        AND cardinality(cv.advisory_ids) > 0
        ${onlyChangedRecords ? sql`AND EXISTS (SELECT 1 FROM advisory_affected a, unnest(a.cves) AS x(cve) JOIN cve_record_change ch ON ch.cve_id = x.cve WHERE a.id = ANY(cv.advisory_ids))` : sql``}
        ${after ? sql`AND (cv.component_id, cv.vulnerability_id) > (${after.component}::bigint, ${after.advisory}::text)` : sql``}
      ORDER BY cv.component_id, cv.vulnerability_id
      LIMIT ${PAGE}
    `),
  );
  const last = rows.at(-1);
  if (!last) return { next: null, changed: 0 };

  const ids = [...new Set(rows.flatMap((r) => r.advisory_ids ?? []))];
  const kept = new Map(
    // Without OSV nothing may come from its advisories; its findings are checked again without it anyway.
    !(await settings.vulnScanners()).osv
      ? []
      : rowsOf(
          await db.execute<Row<AdvisoryRow>>(sql`
            SELECT id, cves, published_at, withdrawn_at, affected, complete, osv_built_at FROM advisory_affected WHERE id = ANY(${sql.param(ids)}::text[])
          `),
        ).map((r) => [r.id, fromRow(r)] as const),
  );
  const sources = await readFixSources(db, settings, kept.values());

  const parse = (v: unknown) => (typeof v === "string" ? (JSON.parse(v) as unknown) : v);
  /** jsonb does not keep the order of keys. */
  const canonical = (v: unknown): unknown =>
    Array.isArray(v) ? v.map(canonical) : v && typeof v === "object" ? Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, canonical(x)]) : v;
  const changed = rows.flatMap((r) => {
    const advisories = (r.advisory_ids ?? []).flatMap((id) => kept.get(id) ?? []);
    const d = decideFix({ base: { state: r.base_fix_state, versions: r.base_fix_versions ?? [] }, described: r.text_fix_version, installed: r.version, purl: r.purl, advisories }, sources);
    const before = [r.fix_state, r.fix_versions, r.fix_answer, parse(r.fix_details), r.fix_boundaries, parse(r.fix_ranges)];
    const now = [d.state, d.versions, d.answer, d.details, d.boundaries, d.ranges];
    return JSON.stringify(canonical(before)) === JSON.stringify(canonical(now)) ? [] : [{ r, d }];
  });
  for (let i = 0; i < changed.length; i += CHUNK) {
    const values = changed.slice(i, i + CHUNK).map(
      ({ r, d }) => sql`(${Number(r.component_id)}::bigint, ${r.vulnerability_id}::text, ${d.state}::text, ${list(d.versions)}, ${d.answer}::text, ${json(d.details)}, ${list(d.boundaries)}, ${json(d.ranges)})`,
    );
    await db.execute(sql`
      UPDATE component_vulnerability cv SET
        fix_state = n.state, fix_versions = n.versions, fix_answer = n.answer, fix_details = n.details, fix_boundaries = n.boundaries, fix_ranges = n.ranges
      FROM (VALUES ${sql.join(values, sql`, `)}) AS n(component_id, vulnerability_id, state, versions, answer, details, boundaries, ranges)
      WHERE cv.component_id = n.component_id AND cv.vulnerability_id = n.vulnerability_id
    `);
  }
  return { next: rows.length < PAGE ? null : { component: Number(last.component_id), advisory: last.vulnerability_id }, changed: changed.length };
}

/** Asks for every finding to be worked out again. */
export async function askForFixes(db: Pick<Database, "execute">): Promise<void> {
  await db.execute(sql`
    INSERT INTO setting (key, value) VALUES (${FIXES_MARK}, ${JSON.stringify(randomUUID())}::jsonb)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
  `);
}

export async function fixesWaiting(db: Database): Promise<boolean> {
  return rowsOf(await db.execute<Row<{ key: string }>>(sql`SELECT key FROM setting WHERE key = ${FIXES_MARK}`)).length > 0;
}

/** The newest load whose changed records were not worked off yet. */
export async function changedRecords(db: Database): Promise<number | null> {
  const load = rowsOf(await db.execute<Row<{ id: number | string | null }>>(sql`SELECT max(load_id) AS id FROM cve_record_change`))[0]?.id;
  return load === null || load === undefined ? null : Number(load);
}

/** How many application packages OSV has answered for since its advisories are kept. */
export async function advisoriesProgress(db: Database): Promise<{ done: number; total: number }> {
  const rows = await db.execute<Row<{ done: number | string; total: number | string }>>(sql`
    SELECT count(*)::int AS total,
           count(*) FILTER (WHERE EXISTS (
             SELECT 1 FROM component_scan_result r WHERE r.component_id = c.id AND r.scanner = 'osv' AND r.rules LIKE ${`%${ADVISORY_RULE}%`}))::int AS done
    FROM component c
    WHERE c.ecosystem <> ALL(${sql.param([...osPackageEcosystems])}::text[]) AND c.purl IS NOT NULL AND ${ofBuilds(sql`c.id`)}
  `);
  const r = rowsOf(rows)[0];
  return { done: Number(r?.done ?? 0), total: Number(r?.total ?? 0) };
}
