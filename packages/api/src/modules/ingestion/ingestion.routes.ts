import { UNRESTRICTED_READ } from "../../modules/environments/environment.service.js";
import type { FastifyInstance } from "fastify";
import { ingestScanFieldsSchema, type IngestScanResponse, type StoredScanResult } from "@sbom/shared";
import { addProjectIds } from "../projects/project-address.js";
import { BadRequestError, ForbiddenError, NotFoundError, UnauthorizedError, ValidationError } from "../../lib/errors.js";
import type { ReadScope, EnvironmentService } from "../environments/environment.service.js";
import type { VerifiedIngestToken } from "./ingest-token.service.js";
import { IngestTokenService } from "./ingest-token.service.js";
import { readSourceOf } from "../source/index.js";

/**
 * `POST /api/v1/scans` - the CI/CD ingestion endpoint.
 *
 * Both integration paths (a Jenkins shared-library step and a GitLab CI
 * `include:` template) post an identical `multipart/form-data` body here, and the
 * API has no way to tell which called it - that is by design.
 *
 * Because pipelines invoke this with `curl -f`, the status code is the contract:
 *   201 - the scan is committed and queryable
 *   400 - the request is malformed (missing file, bad app_name); retrying won't help
 *   401 - bad or missing ingest token
 *   413 - SBOM larger than INGEST_MAX_SBOM_BYTES
 *   415 - not multipart/form-data
 *   422 - the file is not a CycloneDX SBOM
 *   5xx - transient; the pipeline may retry
 *
 * An unrecognised `app_name` is deliberately NOT an error: it auto-creates a
 * `pending_confirmation` project so a build's SBOM is never dropped just
 * because nobody pre-registered the repo.
 */
export async function ingestionRoutes(fastify: FastifyInstance): Promise<void> {
  const { ingestTokens, ingestion, config, vulnWorker, maliciousWorker, environments } =
    fastify.ctx;

  fastify.post(
    "/scans",
    {
      config: {
        // Generous: ~1000 projects building several times a day, and CI
        // bursts (a monorepo pipeline, a mass rebuild) are legitimate. The limit
        // exists to stop a runaway loop, not to shape normal traffic.
        rateLimit: { max: 600, timeWindow: "1 minute" },
      },
    },
    async (request, reply) => {
      // --- 1. authenticate the CI system --------------------------------
      const bearer = IngestTokenService.parseBearer(request.headers.authorization);
      if (!bearer) {
        throw new UnauthorizedError(
          "Missing bearer token. Send `Authorization: Bearer <token>` with the ingest token from your CI credentials store.",
        );
      }
      const verifiedToken = await ingestTokens.verify(bearer);
      if (!verifiedToken) {
        request.log.warn(
          { ip: request.ip, userAgent: request.headers["user-agent"] },
          "ingest rejected: invalid token",
        );
        throw new UnauthorizedError("Invalid or revoked ingest token.");
      }

      // --- 2. read the multipart body -----------------------------------
      if (!request.isMultipart()) {
        return reply.status(415).send({
          error: {
            code: "unsupported_media_type",
            message:
              "This endpoint expects multipart/form-data with an `sbom` file part. " +
              "Example: curl -f -H 'Authorization: Bearer $TOKEN' -F sbom=@sbom.json -F app_name=my-service <url>",
          },
        });
      }

      let sbomBuffer: Buffer | undefined;
      let sbomFilename: string | undefined;
      const rawFields: Record<string, string> = {};

      for await (const part of request.parts()) {
        if (part.type === "file") {
          if (part.fieldname === "sbom" && sbomBuffer === undefined) {
            sbomBuffer = await part.toBuffer();
            sbomFilename = part.filename;
          } else {
            // Every file stream must be consumed or the request never
            // completes. Drain and discard anything unexpected.
            await part.toBuffer();
            request.log.warn({ fieldname: part.fieldname }, "ignoring unexpected file part");
          }
        } else {
          // Multipart values arrive as strings; a repeated field keeps the first.
          rawFields[part.fieldname] ??= String(part.value);
        }
      }

      if (sbomBuffer === undefined) {
        throw new BadRequestError(
          "Missing `sbom` file part. Attach the CycloneDX JSON produced by `syft <image> -o cyclonedx-json`.",
        );
      }
      if (sbomBuffer.length === 0) {
        throw new BadRequestError(
          "The `sbom` file part is empty. Check that the syft step ran and wrote output before the upload.",
        );
      }

      // --- 3. validate metadata fields ----------------------------------
      const parsedFields = ingestScanFieldsSchema.safeParse(rawFields);
      if (!parsedFields.success) {
        throw new ValidationError(
          "Invalid scan metadata.",
          parsedFields.error.issues.map((i) => ({
            field: i.path.join(".") || "_",
            message: i.message,
          })),
        );
      }

      // --- 3b. decide which estate this build belongs to -------------------
      const scope = await resolveIngestScope(
        environments,
        verifiedToken,
        parsedFields.data.environment ?? null,
      );

      // --- 4. ingest ------------------------------------------------------
      const result = await ingestion.ingest({
        fields: parsedFields.data,
        rawSbom: sbomBuffer,
        tokenName: verifiedToken.name,
        scope,
      });

      request.log.info(
        {
          sbomFilename,
          sbomBytes: sbomBuffer.length,
          maxBytes: config.INGEST_MAX_SBOM_BYTES,
        },
        "ingest request completed",
      );

      /*
       * Vulnerability matching is kicked off but never waited for.
       *
       * 201 keeps meaning exactly what it meant before this feature existed - the SBOM
       * is committed and queryable - so a pipeline's `curl -f` is unaffected. Findings
       * appear seconds later. Making this synchronous would put Grype's runtime on every
       * build (measured: ~9s for a 3,000-package image) and would force an impossible
       * choice when Grype fails: fail a build whose SBOM stored perfectly, or return 201
       * while silently recording no vulnerabilities.
       *
       * No-ops when scanning is disabled, so nothing changes for a deployment that has
       * never turned it on.
       */
      vulnWorker.requestSweepAfterIngest();
      /*
       * Checked on the same trigger, and this one matters more than the vulnerability sweep.
       * A malicious release is usually pulled from its registry within a day of discovery, so
       * the build that just installed one is exactly the case worth catching now rather than
       * at the next scheduled pass. Both are fire-and-forget: the receipt does not wait.
       */
      maliciousWorker.requestSweepAfterIngest();

      await addProjectIds(fastify.ctx.db, result).catch((err: unknown) => {
        // The scan is stored; the two ids are an extra.
        request.log.warn({ err }, "could not add project ids to an upload's answer");
      });
      reply.status(201).send(pipelineAnswer(result));
      // Only now: the pipeline has its answer, whatever GitLab does.
      readSourceOf(result.scanId);
      return reply;
    },
  );
}

/**
 * Which estate an upload belongs to.
 *
 * The table this implements, and the reason each row is what it is:
 *
 *   bound token, no environment named   -> the token's own estate.
 *       Every pipeline written before environments existed sends no environment, and the
 *       migration bound every existing token, so those keep working untouched.
 *
 *   bound token, matching name          -> accepted.
 *       Naming the estate you are already restricted to is redundant but honest, and a
 *       pipeline that states its intent should not be punished for it.
 *
 *   bound token, different name         -> refused, 403.
 *       The one row that matters. Honouring the token and ignoring the field would write a
 *       production build into test and return 201, and CI would go green. A pipeline that
 *       says `production` must never be silently redirected.
 *
 *   unbound token, environment named    -> that estate.
 *
 *   unbound token, nothing named        -> refused, 400.
 *       Tokens from INGEST_TOKENS are unbound too: they have no database row to carry an
 *       environment. There is no default environment to fall back on - a build landing in an
 *       environment nobody named is the mistake this table exists to prevent.
 */
export async function resolveIngestScope(
  environments: EnvironmentService,
  token: VerifiedIngestToken,
  requested: string | null,
): Promise<ReadScope> {
  // An ingest token is not a user session: it is trusted for whichever estate it names or
  // is bound to, so access is evaluated as unrestricted here and narrowed by the rules below.
  const unrestricted = UNRESTRICTED_READ;

  /*
    A name that matches no environment says which ones there are: a pipeline log is read long
    after the build, and the fix should be in it. Only a valid pipeline token gets this far, and
    environment names are not secrets. A token tied to one environment is told only its own.
  */
  const named = async (ref: string, onlyFor: { name: string } | null): Promise<ReadScope> => {
    try {
      return await environments.resolve(ref, unrestricted);
    } catch (err) {
      if (!(err instanceof NotFoundError)) throw err;
      const known = onlyFor
        ? `This token uploads to "${onlyFor.name}".`
        : `Environments: ${(await environments.list(unrestricted)).map((e) => e.name).join(", ")}.`;
      throw new NotFoundError(`Environment "${ref}"`, `There is no environment named "${ref}". ${known}`);
    }
  };

  if (token.environmentId) {
    const bound = await environments.resolve(token.environmentId, unrestricted);
    if (requested) {
      const asked = await named(requested, bound);
      if (asked.id !== bound.id) {
        throw new ForbiddenError(
          `This token may only upload to "${bound.name}", but the scan named "${asked.name}". ` +
            "Either use a token for that environment or remove the environment field.",
        );
      }
    }
    return bound;
  }

  if (requested) return named(requested, null);

  throw new BadRequestError(
    "This token can upload to any environment, so the scan must say which one. " +
      "Add an `environment` field naming the target environment.",
  );
}

/** The stored scan in the field names pipelines have always read. See `IngestScanResponse`. */
export function pipelineAnswer(result: StoredScanResult): IngestScanResponse {
  return {
    scanId: result.scanId,
    applicationId: result.instanceId,
    applicationName: result.projectName,
    applicationStatus: result.projectStatus,
    applicationCreated: result.projectCreated,
    redirectedFrom: result.redirectedFrom,
    componentCount: result.componentCount,
    skippedComponents: result.skippedComponents,
    skippedByReason: result.skippedByReason,
    ...(result.projectId === undefined ? {} : { projectId: result.projectId }),
    ...(result.environmentId === undefined ? {} : { environmentId: result.environmentId }),
  };
}
