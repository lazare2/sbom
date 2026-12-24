import { sql, type SQL } from "drizzle-orm";
import type {
  ListScansQuery,
  Paginated,
  ScanSeverityCounts,
  ScanSource,
  ScanSummary,
  SortDirection,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { EnvironmentAccess } from "@sbom/shared";
import { instanceInScope, instanceReadableBy, type ReadAccess, type ReadScope } from "../environments/environment.service.js";
import { NotFoundError } from "../../lib/errors.js";
import { offsetOf, paginate, totalFromRows } from "../../lib/pagination.js";
import { direction, directionNullsLast, orderBy } from "../../lib/sorting.js";
import type { BlobStore } from "../../services/blob-store/index.js";
import { toScanPlatform, type PlatformRow } from "../ingestion/platform-row.js";
import { rowsOf, toIso, type Row } from "../projects/project-instances.service.js";
import { SOURCE_COLUMNS, sourceStatusOf, type SourceRow } from "../source/status.js";
import { APP_DEPENDENCY_PREDICATE, BASE_IMAGE_PREDICATE } from "../vulnerabilities/scope.js";

/**
 * Sort clause for a project's scan history.
 *
 * `s.id` is the unique tail, and it matters more here than elsewhere: two builds of the
 * same commit can share a timestamp to the millisecond, and CI running two pipelines
 * concurrently makes that ordinary rather than rare.
 *
 * Build numbers sort with `NULLS LAST` because a manually uploaded SBOM has none - that is
 * a scan with no build, not build zero.
 */
function scanHistoryOrderBy(sortBy: ListScansQuery["sortBy"], dir: SortDirection): SQL {
  const dir_ = direction(dir);
  const nulls = directionNullsLast(dir);
  const byNewest = sql`s.created_at DESC`;

  switch (sortBy) {
    case "buildNumber":
      return orderBy([sql`s.build_number ${nulls}`, byNewest], sql`s.id`);
    case "commitSha":
      return orderBy([sql`s.commit_sha ${nulls}`, byNewest], sql`s.id`);
    case "branch":
      return orderBy([sql`s.branch ${nulls}`, byNewest], sql`s.id`);
    case "componentCount":
      return orderBy([sql`s.component_count ${dir_}`, byNewest], sql`s.id`);
    case "imageRef":
      return orderBy([sql`s.image_ref ${nulls}`, byNewest], sql`s.id`);
    case "source":
      return orderBy([sql`s.source ${dir_}`, byNewest], sql`s.id`);
    case "scannedAt":
    default:
      return orderBy([sql`s.created_at ${dir_}`], sql`s.id`);
  }
}

interface ScanQueryRow extends PlatformRow, SourceRow {
  id: string;
  instance_id: string;
  project_name?: string;
  created_at: Date | string;
  commit_sha: string | null;
  build_number: string | null;
  pipeline_id: string | null;
  image_ref: string | null;
  branch: string | null;
  component_count: number | string;
  tool_name: string | null;
  tool_version: string | null;
  sbom_size_bytes: number | string;
  sbom_blob_key?: string;
  is_latest: boolean;
  source: ScanSource;
  uploaded_by_email: string | null;
  locations_extracted_at: Date | string | null;
  dependencies_extracted_at: Date | string | null;
  image_digest: string | null;
  version_tag: string | null;
  build_url: string | null;
  /** Only selected by the history list; absent elsewhere. */
  vuln_counts?: ScanSeverityCounts | null;
  app_known_exploited?: number | string | null;
  os_known_exploited?: number | string | null;
  superseded_counts?: (ScanSeverityCounts & { exploited?: { app: number; os: number } }) | null;
  superseded_at?: Date | string | null;
  total?: number | string;
}

export interface ScanDetail extends ScanSummary {
  projectName: string;
  projectStatus: string;
  specVersion: string | null;
  serialNumber: string | null;
  ingestTokenName: string | null;
  sbomSha256: string;
  /** Free-text reason recorded with a manual upload. Null for CI scans. */
  uploadNote: string | null;
  /** The scan immediately before this one for the same project, if any. */
  previousScanId: string | null;
  nextScanId: string | null;
}

export class ScansService {
  constructor(
    private readonly deps: { db: Database; blobStore: BlobStore },
  ) {}

  /** Scan history for one project, newest first by default. */
  async listForInstance(
    instanceId: string,
    query: ListScansQuery,
    access: ReadAccess,
  ): Promise<Paginated<ScanSummary>> {
    const { db } = this.deps;

    const exists = await db.execute<Row<{ id: string }>>(sql`
      SELECT id FROM project_instance WHERE id = ${instanceId}::uuid
    `);
    if (rowsOf(exists).length === 0) throw new NotFoundError("Project");

    const conditions: SQL[] = [
      sql`s.instance_id = ${instanceId}::uuid`,
      instanceReadableBy("a", access),
    ];
    if (query.branch) {
      conditions.push(sql`s.branch = ${query.branch}`);
    }
    const where = sql.join([sql`WHERE `, sql.join(conditions, sql` AND `)]);

    const rows = await db.execute<Row<ScanQueryRow>>(sql`
      SELECT
        s.id, s.instance_id, s.created_at, s.commit_sha, s.build_number,
        s.pipeline_id, s.image_ref, s.branch, s.component_count,
        s.tool_name, s.tool_version, s.sbom_size_bytes,
        s.os_name, s.os_version, s.os_pretty, s.runtimes,
        s.source, s.uploaded_by_email, s.locations_extracted_at, s.dependencies_extracted_at, s.image_digest, s.version_tag, s.build_url, ${SOURCE_COLUMNS},
        (s.id = a.latest_scan_id) AS is_latest,
        vs.counts AS vuln_counts, vs.app_known_exploited, vs.os_known_exploited, vs.superseded_counts, vs.superseded_at,
        count(*) OVER () AS total
      FROM scan s
      JOIN project_instance a ON a.id = s.instance_id
      LEFT JOIN scan_source src ON src.scan_id = s.id
      LEFT JOIN scan_vuln_summary vs ON vs.scan_id = s.id
      ${where}
      ${scanHistoryOrderBy(query.sortBy, query.sortDir)}
      LIMIT ${query.pageSize} OFFSET ${offsetOf(query)}
    `);
    const page = rowsOf(rows);

    /*
      Packages per side, for the page only. Counted after paging rather than joined into the
      query above so the window count and the sort never touch scan_component.
    */
    const sides = new Map<string, { app: number; os: number }>();
    if (page.length > 0) {
      const counted = await db.execute<Row<{ scan_id: string; app: number | string; os: number | string }>>(sql`
        SELECT sc.scan_id,
               count(*) FILTER (WHERE ${APP_DEPENDENCY_PREDICATE}) AS app,
               count(*) FILTER (WHERE ${BASE_IMAGE_PREDICATE}) AS os
        FROM scan_component sc
        JOIN component c ON c.id = sc.component_id
        WHERE sc.scan_id = ANY(${sql.param(page.map((r) => r.id))}::uuid[])
        GROUP BY sc.scan_id
      `);
      for (const r of rowsOf(counted)) sides.set(r.scan_id, { app: Number(r.app), os: Number(r.os) });
    }

    return paginate(
      page.map((r) => ({ ...toScanSummary(r), packages: sides.get(r.id) ?? { app: 0, os: 0 } })),
      totalFromRows(page),
      query,
    );
  }

  /**
   * One scan, with the ids of its neighbours in the same project's history.
   *
   * The neighbour ids let the UI page through builds and seed the diff view's
   * "compare with the previous build" default without a second round trip.
   */
  async getById(scanId: string, access: ReadAccess): Promise<ScanDetail> {
    const rows = await this.deps.db.execute<
      Row<ScanQueryRow & {
        project_name: string;
        project_status: string;
        spec_version: string | null;
        serial_number: string | null;
        ingest_token_name: string | null;
        sbom_sha256: string;
        upload_note: string | null;
        previous_scan_id: string | null;
        next_scan_id: string | null;
      }>
    >(sql`
      SELECT
        s.id, s.instance_id, s.created_at, s.commit_sha, s.build_number,
        s.pipeline_id, s.image_ref, s.branch, s.component_count,
        s.tool_name, s.tool_version, s.sbom_size_bytes,
        s.os_name, s.os_version, s.os_pretty, s.runtimes, s.sbom_sha256,
        s.spec_version, s.serial_number, s.ingest_token_name,
        s.source, s.uploaded_by_email, s.locations_extracted_at, s.dependencies_extracted_at, s.image_digest, s.version_tag, s.build_url, ${SOURCE_COLUMNS}, s.upload_note,
        a.name AS project_name,
        a.status AS project_status,
        (s.id = a.latest_scan_id) AS is_latest,
        (SELECT p.id FROM scan p
          WHERE p.instance_id = s.instance_id
            AND (p.created_at, p.id) < (s.created_at, s.id)
          ORDER BY p.created_at DESC, p.id DESC LIMIT 1) AS previous_scan_id,
        (SELECT n.id FROM scan n
          WHERE n.instance_id = s.instance_id
            AND (n.created_at, n.id) > (s.created_at, s.id)
          ORDER BY n.created_at ASC, n.id ASC LIMIT 1) AS next_scan_id
      FROM scan s
      JOIN project_instance a ON a.id = s.instance_id
      LEFT JOIN scan_source src ON src.scan_id = s.id
      WHERE s.id = ${scanId}::uuid AND ${instanceReadableBy("a", access)}
    `);

    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Scan");

    return {
      ...toScanSummary(row),
      projectName: row.project_name,
      projectStatus: row.project_status,
      specVersion: row.spec_version,
      serialNumber: row.serial_number,
      ingestTokenName: row.ingest_token_name,
      sbomSha256: row.sbom_sha256,
      uploadNote: row.upload_note,
      previousScanId: row.previous_scan_id,
      nextScanId: row.next_scan_id,
    };
  }

  /**
   * Fetches the original CycloneDX document for a scan.
   *
   * Serving the stored bytes rather than re-serialising the parsed rows is the
   * point of keeping the raw blob at all: it is the auditable artifact, byte-for-
   * byte what the CI pipeline uploaded.
   */
  async getRawSbom(
    scanId: string,
    access: ReadAccess,
  ): Promise<{ body: Buffer; filename: string }> {
    const rows = await this.deps.db.execute<Row<{
      sbom_blob_key: string;
      build_number: string | null;
      created_at: Date | string;
      project_name: string;
    }>>(sql`
      SELECT s.sbom_blob_key, s.build_number, s.created_at, a.name AS project_name
      FROM scan s JOIN project_instance a ON a.id = s.instance_id
      WHERE s.id = ${scanId}::uuid AND ${instanceReadableBy("a", access)}
    `);

    const row = rowsOf(rows)[0];
    if (!row) throw new NotFoundError("Scan");

    // Throws NotFoundError if the blob is gone - e.g. trimmed by a raw-SBOM
    // retention sweep while the scan row itself was retained.
    const body = await this.deps.blobStore.get(row.sbom_blob_key);

    const stamp = toIso(row.created_at)!.slice(0, 10);
    const build = row.build_number ? `-build-${row.build_number}` : "";
    const safeName = row.project_name.replace(/[^A-Za-z0-9._-]+/g, "_");
    return { body, filename: `${safeName}${build}-${stamp}.cdx.json` };
  }

  /** Recent scan activity across all projects, for the dashboard. */
  async listRecent(
    limit: number,
    scope: ReadScope,
  ): Promise<Array<ScanSummary & { projectName: string }>> {
    const rows = await this.deps.db.execute<Row<ScanQueryRow>>(sql`
      SELECT
        s.id, s.instance_id, s.created_at, s.commit_sha, s.build_number,
        s.pipeline_id, s.image_ref, s.branch, s.component_count,
        s.tool_name, s.tool_version, s.sbom_size_bytes,
        s.os_name, s.os_version, s.os_pretty, s.runtimes,
        s.source, s.uploaded_by_email, s.locations_extracted_at, s.dependencies_extracted_at, s.image_digest, s.version_tag, s.build_url, ${SOURCE_COLUMNS},
        a.name AS project_name,
        (s.id = a.latest_scan_id) AS is_latest
      FROM scan s
      JOIN project_instance a ON a.id = s.instance_id
      LEFT JOIN scan_source src ON src.scan_id = s.id
      WHERE ${instanceInScope("a", scope)}
      ORDER BY s.created_at DESC
      LIMIT ${limit}
    `);
    return rowsOf(rows).map((r) => ({
      ...toScanSummary(r),
      // Always selected by this query, unlike the per-project variants where
      // the app name is already known from the page context.
      projectName: r.project_name ?? "",
    }));
  }
}

function toScanSummary(row: ScanQueryRow): ScanSummary {
  return {
    id: row.id,
    instanceId: row.instance_id,
    createdAt: toIso(row.created_at)!,
    commitSha: row.commit_sha,
    buildNumber: row.build_number,
    pipelineId: row.pipeline_id,
    imageRef: row.image_ref,
    branch: row.branch,
    componentCount: Number(row.component_count),
    toolName: row.tool_name,
    toolVersion: row.tool_version,
    sbomSizeBytes: Number(row.sbom_size_bytes),
    isLatest: row.is_latest === true,
    platform: toScanPlatform(row),
    imageDigest: row.image_digest ?? null,
    versionTag: row.version_tag ?? null,
    buildUrl: row.build_url ?? null,
    sourceCheck: sourceStatusOf(row),
    // Defaulted rather than asserted: `listRecent` and the per-project list
    // both select these, but a future query that forgets to should degrade to
    // "looks like CI" instead of rendering `undefined` as a badge.
    source: row.source ?? "ci",
    uploadedByEmail: row.uploaded_by_email ?? null,
    locationsExtractedAt: toIso(row.locations_extracted_at ?? null),
    dependenciesExtractedAt: toIso(row.dependencies_extracted_at ?? null),
    vulnerabilities: row.vuln_counts
      ? {
          today: row.vuln_counts,
          whenReplaced: row.superseded_counts ? { app: row.superseded_counts.app, os: row.superseded_counts.os } : null,
          replacedAt: toIso(row.superseded_at ?? null),
          kev: {
            today: { app: Number(row.app_known_exploited ?? 0), os: Number(row.os_known_exploited ?? 0) },
            whenReplaced: row.superseded_counts?.exploited ?? null,
          },
        }
      : null,
  };
}
