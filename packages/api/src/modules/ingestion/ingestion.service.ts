import { eq, inArray, sql } from "drizzle-orm";
import type {
  DuplicateSbomDetails,
  IngestScanFields,
  StoredScanResult,
  ManualUploadFields,
  ManualUploadResponse,
  ScanSource,
} from "@sbom/shared";
import type { Database } from "../../db/client.js";
import type { ReadScope } from "../environments/environment.service.js";
import {
  projectInstance,
  projectAlias,
  component,
  scan,
  scanComponent,
  type ProjectInstanceRow,
} from "../../db/schema.js";
import { sha256Hex } from "../../lib/crypto.js";
import { ConflictError, NotFoundError } from "../../lib/errors.js";
import { sbomBlobKey, type BlobStore } from "../../services/blob-store/index.js";
import { rowsOf, type Row } from "../projects/project-instances.service.js";
import { countSkipped, parseCycloneDx, type ParsedComponent } from "./cyclonedx.js";
import { platformSummary } from "./platform.js";
import { ensureEverywhere, ensureProject } from "../projects/project-sql.js";
import { imageDigest, plainRepositoryAddress, plainWebAddress } from "../source/address.js";

/**
 * Postgres allows at most 65535 bind parameters per statement. `component` has 6
 * inserted columns and `scan_component` has 9, so these chunk sizes keep both
 * comfortably under the ceiling while still being few enough round trips that a
 * 50k-component image ingests in tens of statements rather than thousands.
 *
 * The scan_component chunk came down from 2000 when the three location columns were added,
 * and again to 1200 when the two dependant columns brought it to 9. 1200 x 9 is 10,800
 * parameters, well inside the limit -- but the margin is not really about the count. Two of
 * those nine are text[], and an array binds as a single parameter whose size is unbounded
 * rather than as a scalar, so the statement's real weight is bytes rather than placeholders.
 */
const COMPONENT_INSERT_CHUNK = 1000;
const SCAN_COMPONENT_INSERT_CHUNK = 1200;
const COMPONENT_LOOKUP_CHUNK = 5000;

/**
 * Namespace for the per-project advisory lock taken by manual uploads, so the
 * key cannot collide with one taken anywhere else. `0x53424F4D` is "SBOM" in
 * ASCII, and fits int4 - the type both keys of `pg_advisory_xact_lock` take.
 */
const MANUAL_UPLOAD_LOCK_NAMESPACE = 0x53424f4d;

function chunk<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }
  return out;
}

export interface IngestInput {
  fields: IngestScanFields;
  rawSbom: Buffer;
  tokenName: string;
  /** Decided by the route from the token's binding and the upload's environment field. */
  scope: ReadScope;
}

/** A signed-in user uploading an SBOM for a project they picked in the UI. */
export interface ManualIngestInput {
  /** From the URL, not from the SBOM: the target is chosen by the person, not the document. */
  instanceId: string;
  fields: ManualUploadFields;
  rawSbom: Buffer;
  uploader: { id: string; email: string };
}

interface ResolvedInstance {
  app: ProjectInstanceRow;
  created: boolean;
  /** The submitted `app_name`, when an alias redirected it elsewhere. */
  redirectedFrom: string | null;
}

/**
 * Which project a scan belongs to, and how that was decided.
 *
 * CI submits a name and the platform resolves it (matching, aliasing, or
 * auto-creating). A manual upload names the project by id, so there is nothing
 * to resolve and nothing to auto-create - the target already exists because the
 * user navigated to it.
 */
/** Who an auto-created project is recorded as created by. */
interface Creator {
  userId: string | null;
  label: string | null;
}

function creatorOf(p: { uploadedBy: { id: string; email: string } | null; ingestTokenName?: string | null }): Creator {
  if (p.uploadedBy) return { userId: p.uploadedBy.id, label: p.uploadedBy.email };
  return { userId: null, label: p.ingestTokenName ? `CI scan (${p.ingestTokenName})` : "CI scan" };
}

type IngestTarget =
  /*
    By name, which is how a pipeline uploads. The estate has to travel with the name because
    the name alone is no longer unique -- `payments-api` exists in every environment that
    deploys it, and the whole point is that those are different projects.
  */
  | { kind: "app_name"; appName: string; scope: ReadScope }
  /*
    By id, which is how a person uploads from a project's own page. No scope: the
    project is already in exactly one environment, and accepting one here would let a
    caller assert an estate that disagrees with the record.
  */
  | { kind: "instance_id"; instanceId: string };

/** The CI/CD-shaped metadata columns, normalised away from the two form shapes. */
interface ScanMetadata {
  commitSha: string | null;
  buildNumber: string | null;
  pipelineId: string | null;
  imageRef: string | null;
  branch: string | null;
  /** Only pipelines send these; a manual upload leaves them out. */
  repositoryId?: string | null;
  repositoryUrl?: string | null;
  imageDigest?: string | null;
  versionTag?: string | null;
  buildUrl?: string | null;
}

interface Provenance {
  source: ScanSource;
  ingestTokenName: string | null;
  uploadedBy: { id: string; email: string } | null;
  note: string | null;
  /**
   * Refuse the write with a 409 when this project already holds a
   * byte-identical SBOM. Off for CI: a pipeline re-scanning an unchanged artifact
   * legitimately produces the same bytes, and rejecting that would break the
   * `curl -f` contract for a non-problem.
   */
  rejectDuplicate: boolean;
}

interface StoredScan {
  scanId: string;
  resolved: ResolvedInstance;
  /** True when this scan became the project's current state. */
  becameLatest: boolean;
  /** An earlier scan of this project with identical bytes, if one existed. */
  duplicateOfScanId: string | null;
}

export interface Logger {
  info(obj: unknown, msg?: string): void;
  warn(obj: unknown, msg?: string): void;
}

export class IngestionService {
  constructor(
    private readonly deps: {
      db: Database;
      blobStore: BlobStore;
      logger: Logger;
    },
  ) {}

  /**
   * Ingest one SBOM posted by a CI/CD pipeline.
   *
   * Thin wrapper over `store()`; the interesting behaviour is documented there.
   */
  async ingest(input: IngestInput): Promise<StoredScanResult> {
    const { fields, rawSbom, tokenName, scope } = input;
    const details = buildDetails(fields);
    if (details.ignored.length > 0) {
      this.deps.logger.warn({ appName: fields.app_name, tokenName, fields: details.ignored }, "ignored upload fields that are not what they should be");
    }

    const stored = await this.store({
      rawSbom,
      target: { kind: "app_name", appName: fields.app_name, scope },
      metadata: {
        commitSha: fields.commit_sha ?? null,
        buildNumber: fields.build_number ?? null,
        pipelineId: fields.pipeline_id ?? null,
        imageRef: fields.image_ref ?? null,
        branch: fields.branch ?? null,
        repositoryId: fields.repository_id ?? null,
        repositoryUrl: plainRepositoryAddress(fields.repository_url),
        imageDigest: details.imageDigest,
        versionTag: details.versionTag,
        buildUrl: details.buildUrl,
      },
      provenance: {
        source: "ci",
        ingestTokenName: tokenName,
        uploadedBy: null,
        note: null,
        rejectDuplicate: false,
      },
      logContext: { appNameSubmitted: fields.app_name, tokenName },
    });

    return stored.response;
  }

  /**
   * Ingest one SBOM uploaded by hand from a project's scan history.
   *
   * Goes through exactly the same `store()` as the CI path, which is the whole
   * requirement: the resulting scan is a normal scan. It is searchable, it appears
   * in diffs and analytics, and it becomes the project's current build. The
   * only differences are at the edges - the project is identified by id rather
   * than resolved from a name, nothing is ever auto-created, and a byte-identical
   * re-upload is refused rather than silently duplicated.
   */
  async ingestManual(input: ManualIngestInput): Promise<ManualUploadResponse> {
    const { instanceId, fields, rawSbom, uploader } = input;

    const stored = await this.store({
      rawSbom,
      target: { kind: "instance_id", instanceId },
      metadata: {
        commitSha: fields.commit_sha ?? null,
        buildNumber: fields.build_number ?? null,
        // A manual upload has no pipeline. Left null rather than invented, so
        // "which pipeline produced this" stays an honest question to ask of the row.
        pipelineId: null,
        imageRef: fields.image_ref ?? null,
        branch: fields.branch ?? null,
      },
      provenance: {
        source: "manual",
        ingestTokenName: null,
        uploadedBy: uploader,
        note: fields.note ?? null,
        rejectDuplicate: !fields.allow_duplicate,
      },
      logContext: { uploadedBy: uploader.email, allowDuplicate: fields.allow_duplicate },
    });

    return {
      ...stored.response,
      source: "manual",
      becameLatest: stored.becameLatest,
      duplicateOfScanId: stored.duplicateOfScanId,
    };
  }

  /**
   * Parse, store and link one SBOM. The single path both entry points take.
   *
   * Ordering is deliberate and load-bearing:
   *   1. Parse first - a document that isn't CycloneDX is rejected before we
   *      write anything anywhere.
   *   2. Store the raw blob second, OUTSIDE the transaction. The write is
   *      content-addressed and idempotent, so a retry is free. If the
   *      transaction then fails we leak an unreferenced blob, which the retention
   *      sweep collects. The opposite order would risk a committed `scan` row
   *      pointing at a blob that was never written - an unrecoverable hole in the
   *      audit trail.
   *   3. Do all relational work in one transaction, so a scan is never visible
   *      without its components, and `latest_scan_id` never points at a
   *      half-populated scan.
   */
  private async store(input: {
    rawSbom: Buffer;
    target: IngestTarget;
    metadata: ScanMetadata;
    provenance: Provenance;
    logContext: Record<string, unknown>;
  }): Promise<{ response: StoredScanResult } & StoredScan> {
    const { db, blobStore, logger } = this.deps;
    const { rawSbom, target, metadata, provenance } = input;

    const parsed = parseCycloneDx(rawSbom);

    const sbomSha256 = sha256Hex(rawSbom);
    const blobKey = sbomBlobKey(sbomSha256);
    const put = await blobStore.put(blobKey, rawSbom);

    const result = await db.transaction(async (tx): Promise<StoredScan> => {
      const resolved = await this.resolveTarget(tx, target, creatorOf(provenance));

      /*
       * Serialise manual uploads per project so the duplicate check below is
       * a guarantee rather than a hope: without this, a double-clicked upload
       * button fires two requests that both look for an existing scan, both find
       * none, and both insert.
       *
       * A unique index on (instance_id, sbom_sha256) would be the stronger
       * fix, but it is not available: CI re-scanning an unchanged artifact
       * produces the same bytes legitimately, and the ingest endpoint must not
       * start failing builds over it. Locking only on the manual path leaves the
       * CI contract untouched, and manual uploads are rare enough that
       * serialising them costs nothing.
       */
      if (provenance.source === "manual") {
        await tx.execute(sql`
          SELECT pg_advisory_xact_lock(
            ${MANUAL_UPLOAD_LOCK_NAMESPACE},
            hashtext(${resolved.app.id})
          )
        `);
      }

      // Looked up whenever a duplicate is *possible*, not only when it is
      // refused: a forced duplicate still reports which scan it repeats, so the
      // person who forced it can see what they now have two of.
      const duplicate =
        provenance.source === "manual"
          ? await this.findDuplicate(tx, resolved.app.id, sbomSha256)
          : null;

      if (duplicate && provenance.rejectDuplicate) {
        throw new ConflictError(
          "This project has already received this exact SBOM. " +
            "Re-upload it only if you intend to record a second identical build.",
          duplicate,
        );
      }

      const [inserted] = await tx
        .insert(scan)
        .values({
          instanceId: resolved.app.id,
          commitSha: metadata.commitSha,
          buildNumber: metadata.buildNumber,
          pipelineId: metadata.pipelineId,
          // Fall back to the image the SBOM says it describes when the submitter
          // did not pass one explicitly - Syft records it in metadata.component.
          imageRef: metadata.imageRef ?? parsed.subjectName ?? null,
          branch: metadata.branch,
          repositoryId: metadata.repositoryId ?? null,
          repositoryUrl: metadata.repositoryUrl ?? null,
          imageDigest: metadata.imageDigest ?? null,
          versionTag: metadata.versionTag ?? null,
          buildUrl: metadata.buildUrl ?? null,
          ingestTokenName: provenance.ingestTokenName,
          source: provenance.source,
          uploadedByUserId: provenance.uploadedBy?.id ?? null,
          uploadedByEmail: provenance.uploadedBy?.email ?? null,
          uploadNote: provenance.note,
          sbomBlobKey: blobKey,
          sbomSizeBytes: rawSbom.length,
          sbomSha256,
          specVersion: parsed.specVersion,
          serialNumber: parsed.serialNumber,
          toolName: parsed.toolName,
          toolVersion: parsed.toolVersion,
          componentCount: parsed.components.length,
          // Observed OS and runtimes. Denormalised onto the scan so every list
          // and detail view can show "what this runs on" without a join.
          osName: parsed.platform.osName,
          osVersion: parsed.platform.osVersion,
          osPretty: parsed.platform.osPretty,
          runtimes: parsed.platform.runtimes,
          /*
           * Stamped because this scan was parsed by code that extracts locations, whether or
           * not the SBOM turned out to carry any. That is exactly the distinction the column
           * exists for: without it, a scan from a tool that emits no locations is
           * indistinguishable from one ingested before the platform looked, and the backfill
           * would keep re-reading its blob forever to rediscover that there is nothing there.
           */
          locationsExtractedAt: new Date(),
          // Stamped together because one parse produced both. A scan ingested by this code
          // has had its dependency graph read, even when that graph turned out to be empty --
          // which is exactly the case the marker exists to distinguish from "not looked at".
          dependenciesExtractedAt: new Date(),
        })
        .returning();

      if (!inserted) throw new Error("failed to insert scan row");

      await this.linkComponents(tx, {
        scanId: inserted.id,
        instanceId: resolved.app.id,
        createdAt: inserted.createdAt,
        components: parsed.components,
      });

      const becameLatest = await this.updateInstancePointer(tx, {
        instanceId: resolved.app.id,
        scanId: inserted.id,
        scanCreatedAt: inserted.createdAt,
      });

      return {
        scanId: inserted.id,
        resolved,
        becameLatest,
        duplicateOfScanId: duplicate?.existingScanId ?? null,
      };
    });

    logger.info(
      {
        ...input.logContext,
        scanId: result.scanId,
        source: provenance.source,
        instanceId: result.resolved.app.id,
        projectName: result.resolved.app.name,
        projectCreated: result.resolved.created,
        redirectedFrom: result.resolved.redirectedFrom,
        becameLatest: result.becameLatest,
        duplicateOfScanId: result.duplicateOfScanId,
        components: parsed.components.length,
        skipped: parsed.skipped.length,
        duplicatesCollapsed: parsed.duplicatesCollapsed,
        platform: platformSummary(parsed.platform),
        sbomBytes: rawSbom.length,
        blobDeduplicated: put.deduplicated,
      },
      "scan ingested",
    );

    return {
      ...result,
      response: {
        scanId: result.scanId,
        instanceId: result.resolved.app.id,
        projectName: result.resolved.app.name,
        projectStatus: result.resolved.app.status,
        projectCreated: result.resolved.created,
        redirectedFrom: result.resolved.redirectedFrom,
        componentCount: parsed.components.length,
        skippedComponents: parsed.skipped.length,
        skippedByReason: countSkipped(parsed.skipped),
      },
    };
  }

  /**
   * An earlier scan of this project carrying byte-identical SBOM content.
   *
   * Scoped to the one project on purpose. The same SBOM appearing under two
   * projects is normal - a shared base image, or a monorepo publishing the
   * same artifact twice - and is not something to warn about. The blob store
   * already deduplicates the payload itself, so this is about not recording the
   * same build twice, not about storage.
   */
  private async findDuplicate(
    tx: Database,
    instanceId: string,
    sbomSha256: string,
  ): Promise<DuplicateSbomDetails | null> {
    const result = await tx.execute<
      Row<{
        id: string;
        created_at: Date | string;
        build_number: string | null;
        is_latest: boolean;
      }>
    >(sql`
      SELECT s.id, s.created_at, s.build_number, (s.id = a.latest_scan_id) AS is_latest
      FROM scan s
      JOIN project_instance a ON a.id = s.instance_id
      WHERE s.instance_id = ${instanceId}::uuid
        AND s.sbom_sha256 = ${sbomSha256}
      ORDER BY s.created_at DESC
      LIMIT 1
    `);

    const row = rowsOf(result)[0];
    if (!row) return null;

    return {
      existingScanId: row.id,
      existingScanCreatedAt: new Date(row.created_at).toISOString(),
      existingBuildNumber: row.build_number,
      existingIsLatest: row.is_latest === true,
    };
  }

  /**
   * Resolve the target project.
   *
   * The two kinds are genuinely different operations, not two spellings of one:
   * a name may match nothing and be auto-created, whereas an id either exists or
   * the request is a 404. A manual upload must never auto-create a project -
   * the user reached the upload form by navigating to a project that already
   * exists, so an id that resolves to nothing means the record was deleted
   * underneath them, and inventing a replacement would be the wrong answer.
   */
  private async resolveTarget(
    tx: Database,
    target: IngestTarget,
    creator: Creator,
  ): Promise<ResolvedInstance> {
    if (target.kind === "app_name") {
      return this.resolveInstance(tx, target.appName, target.scope, creator);
    }

    const [row] = await tx
      .select()
      .from(projectInstance)
      .where(eq(projectInstance.id, target.instanceId))
      .limit(1);

    if (!row) throw new NotFoundError("Project");
    return { app: row, created: false, redirectedFrom: null };
  }

  /**
   * Map the submitted `app_name` onto a project, in this order:
   *   1. Exact (case-insensitive) name match.
   *   2. A "merge always" alias, which redirects the scan to the merge target.
   *   3. Auto-create as `pending_confirmation`.
   *
   * Step 3 is why the ingest endpoint never rejects an unknown app: losing a
   * build's SBOM because nobody pre-registered the repo would be a worse
   * outcome than an admin having a queue of projects to confirm.
   */
  private async resolveInstance(
    tx: Database,
    appName: string,
    scope: ReadScope,
    creator: Creator,
  ): Promise<ResolvedInstance> {
    const byName = await this.findByName(tx, appName, scope);
    if (byName) return { app: byName, created: false, redirectedFrom: null };

    const [alias] = await tx
      .select({ instanceId: projectAlias.instanceId })
      .from(projectAlias)
      .where(
        sql`lower(${projectAlias.aliasName}) = lower(${appName}) AND ${projectAlias.environmentId} = ${scope.id}::uuid`,
      )
      .limit(1);

    if (alias) {
      const [target] = await tx
        .select()
        .from(projectInstance)
        .where(eq(projectInstance.id, alias.instanceId))
        .limit(1);
      if (target) {
        return { app: target, created: false, redirectedFrom: appName };
      }
      // Alias pointing at a deleted project. The FK is ON DELETE CASCADE so
      // this should be unreachable, but falling through to auto-create is the
      // safe behaviour if it ever happens.
      this.deps.logger.warn({ appName, aliasTarget: alias.instanceId }, "alias target missing");
    }

    /*
     * A new project: created in every environment at once, because projects are platform-wide.
     * Only this build's scan goes to the environment it was sent to.
     *
     * Two builds of a brand-new project can arrive concurrently and race on the unique
     * lower(name) indexes. Every insert is ON CONFLICT DO NOTHING, which never aborts the
     * transaction (catching a unique violation did: Postgres refused every statement after it,
     * so the loser got a 500). Under READ COMMITTED the loser blocks until the winner commits,
     * inserts nothing, and then reads the winner's row below.
     *
     * The same path repairs a project that is missing from this environment - one created
     * before an environment existed, say - by adding it here with the project's own status.
     */
    const projectId = await ensureProject(tx, appName);
    await ensureEverywhere(tx, projectId, {
      name: appName,
      status: "pending_confirmation",
      createdByUserId: creator.userId,
      createdByLabel: creator.label,
    });
    const created = await this.findByName(tx, appName, scope);
    if (created) {
      // New when no scan has been stored on it in any environment yet.
      const fresh = await tx.execute<Row<{ n: number }>>(sql`
        SELECT count(*)::int AS n FROM project_instance WHERE project_id = ${projectId}::uuid AND scan_count > 0
      `);
      return { app: created, created: Number(rowsOf(fresh)[0]?.n ?? 0) === 0, redirectedFrom: null };
    }

    throw new Error(`could not resolve or create project "${appName}"`);
  }

  private async findByName(
    tx: Database,
    name: string,
    scope: ReadScope,
  ): Promise<ProjectInstanceRow | undefined> {
    const [row] = await tx
      .select()
      .from(projectInstance)
      .where(
        sql`lower(${projectInstance.name}) = lower(${name}) AND ${projectInstance.environmentId} = ${scope.id}::uuid`,
      )
      .limit(1);
    return row;
  }

  /**
   * Upsert the parsed components into the shared `component` table, then link
   * them to this scan.
   *
   * `ON CONFLICT DO NOTHING` followed by a SELECT, rather than the
   * `DO UPDATE SET id = id RETURNING` trick: the no-op update would write a dead
   * tuple for every already-known package on every scan, which at thousands of
   * scans a day would bloat and thrash `component` for no benefit.
   */
  private async linkComponents(
    tx: Database,
    args: {
      scanId: string;
      instanceId: string;
      createdAt: Date;
      components: readonly ParsedComponent[];
    },
  ): Promise<void> {
    if (args.components.length === 0) return;

    for (const batch of chunk(args.components, COMPONENT_INSERT_CHUNK)) {
      await tx
        .insert(component)
        .values(
          batch.map((c) => ({
            identityHash: c.identityHash,
            name: c.name,
            version: c.version,
            ecosystem: c.ecosystem,
            purl: c.purl,
            cpe: c.cpe,
            kind: c.kind,
          })),
        )
        .onConflictDoNothing({ target: component.identityHash });
    }

    // Resolve every identity hash to its component id. Chunked to stay under the
    // bind-parameter ceiling.
    const idByHash = new Map<string, number>();
    const hashes = args.components.map((c) => c.identityHash);
    for (const batch of chunk(hashes, COMPONENT_LOOKUP_CHUNK)) {
      const rows = await tx
        .select({ id: component.id, identityHash: component.identityHash })
        .from(component)
        .where(inArray(component.identityHash, batch));
      for (const row of rows) idByHash.set(row.identityHash, row.id);
    }

    const links = args.components.map((c) => {
      const componentId = idByHash.get(c.identityHash);
      if (componentId === undefined) {
        // Unreachable: we just inserted or found every hash inside this
        // transaction. Failing loudly beats silently storing a partial scan.
        throw new Error(`component id missing for identity hash ${c.identityHash}`);
      }
      return {
        scanId: args.scanId,
        componentId,
        instanceId: args.instanceId,
        createdAt: args.createdAt,
        paths: c.paths,
        pathCount: c.pathCount,
        layerId: c.layerId,
        pulledInBy: c.pulledInBy,
        pulledInByCount: c.pulledInByCount,
      };
    });

    for (const batch of chunk(links, SCAN_COMPONENT_INSERT_CHUNK)) {
      await tx.insert(scanComponent).values(batch);
    }
  }

  /**
   * Advance the project's denormalised current-state pointers.
   *
   * `scan_count` always increments, but `latest_scan_id` only moves forward: two
   * builds ingesting concurrently would otherwise leave the pointer on whichever
   * transaction happened to commit last, which is not necessarily the newer
   * scan. The CASE guard makes commit order irrelevant.
   */
  private async updateInstancePointer(
    tx: Database,
    args: { instanceId: string; scanId: string; scanCreatedAt: Date },
  ): Promise<boolean> {
    // Locked, so two builds ingesting at once agree on which one they replaced.
    const previous = await tx.execute<Row<{ latest_scan_id: string | null }>>(sql`
      SELECT latest_scan_id FROM project_instance WHERE id = ${args.instanceId}::uuid FOR NO KEY UPDATE
    `);
    const replaced = rowsOf(previous)[0]?.latest_scan_id ?? null;

    const result = await tx.execute<Row<{ became_latest: boolean }>>(sql`
      UPDATE ${projectInstance}
      SET scan_count = ${projectInstance.scanCount} + 1,
          latest_scan_id = CASE
            WHEN ${projectInstance.lastScanAt} IS NULL OR ${projectInstance.lastScanAt} <= ${args.scanCreatedAt}
            THEN ${args.scanId}::uuid
            ELSE ${projectInstance.latestScanId}
          END,
          last_scan_at = CASE
            WHEN ${projectInstance.lastScanAt} IS NULL OR ${projectInstance.lastScanAt} <= ${args.scanCreatedAt}
            THEN ${args.scanCreatedAt}::timestamptz
            ELSE ${projectInstance.lastScanAt}
          END,
          updated_at = now()
      WHERE ${projectInstance.id} = ${args.instanceId}::uuid
      RETURNING (${projectInstance.latestScanId} = ${args.scanId}::uuid) AS became_latest
    `);

    // RETURNING sees the post-update row, so this reads the outcome of the CASE
    // above rather than re-deriving it in JS - the one place that cannot disagree
    // with what was actually written.
    const becameLatest = rowsOf(result)[0]?.became_latest === true;

    /*
      The build this one replaced keeps its counts as they stood right now, beside the live
      ones that go on moving with every database update. Only the first replacement counts:
      "when it was replaced" is one moment. A build that was never matched has no counts to
      keep, and its history shows the figure as not recorded.
    */
    if (becameLatest && replaced !== null && replaced !== args.scanId) {
      await tx.execute(sql`
        UPDATE scan_vuln_summary
           SET superseded_at = now(), superseded_counts = counts || jsonb_build_object(
                 'exploited', jsonb_build_object('app', app_known_exploited, 'os', os_known_exploited))
         WHERE scan_id = ${replaced}::uuid
           AND superseded_at IS NULL
           AND counts IS NOT NULL
      `);
    }
    return becameLatest;
  }
}

/** The optional build details as they are stored, and the names of those that were sent but cannot be used. */
export function buildDetails(fields: Pick<IngestScanFields, "image_digest" | "version_tag" | "build_url">): {
  imageDigest: string | null;
  versionTag: string | null;
  buildUrl: string | null;
  ignored: string[];
} {
  const sent = (v: string | undefined) => v?.trim() || null;
  const tag = sent(fields.version_tag);
  const address = sent(fields.build_url);
  const found = {
    image_digest: imageDigest(fields.image_digest),
    version_tag: tag && tag.length <= 255 && !/[\u0000-\u001f]/.test(tag) ? tag : null,
    build_url: address && address.length <= 2048 ? plainWebAddress(address) : null,
  };
  return {
    imageDigest: found.image_digest,
    versionTag: found.version_tag,
    buildUrl: found.build_url,
    ignored: (["image_digest", "version_tag", "build_url"] as const).filter((k) => sent(fields[k]) !== null && found[k] === null),
  };
}
