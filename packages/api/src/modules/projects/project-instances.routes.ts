import { readAccess, requireScope } from "../environments/scope.js";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  idParamSchema,
  listProjectInstancesQuerySchema,
  listRemovedComponentsQuerySchema,
  listScanComponentsQuerySchema,
  listScansQuerySchema,
  scanDiffQuerySchema,
} from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";
import { projectRoute } from "../projects/project-address.js";

/**
 * Read-only endpoints of a project in one environment.
 *
 * Every route sits behind `requireAuth` but not `requireAdmin`: per the access
 * model for this phase, any authenticated user can read every project and all
 * of its SBOM data. There is deliberately no per-project or per-squad
 * filtering here.
 */
export async function projectInstanceRoutes(fastify: FastifyInstance): Promise<void> {
  const { projects, scans, diff } = fastify.ctx;

  // Applied to every route in this plugin scope.
  fastify.addHook("preHandler", fastify.requireAuth);

  const list = async (request: FastifyRequest, reply: FastifyReply) => {
    const query = parseOrThrow(listProjectInstancesQuerySchema, request.query, "Query");
    return reply.send(await projects.list(query, await requireScope(request)));
  };
  projectRoute(fastify, { method: "GET", project: "/environments/:environment/projects" }, list);

  /** Where an instance id from before projects had ids leads now, for old bookmarks and report emails. */
  fastify.get("/project-instances/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const found = await projects.getById(id, await readAccess(request));
    return reply.send({ projectId: found.projectId, environmentId: found.environment.id });
  });

  /** Distinct values for an attribute key, for the list view's filter dropdowns. */
  projectRoute(fastify, { method: "GET", project: "/environments/:environment/attribute-values/:key" }, async (request, reply) => {
    const { key } = parseOrThrow(
      z.object({ key: z.string().regex(/^[a-z][a-z0-9_]*$/, "must be lower_snake_case") }),
      request.params,
      "Params",
    );
    return reply.send({
      values: await projects.listAttributeValues(key, await requireScope(request)),
    });
  });

  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await projects.getById(id, await readAccess(request)));
  });

  /** Components of the project's current state (its latest scan). */
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/components" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(listScanComponentsQuerySchema, request.query, "Query");
    return reply.send(
      await projects.listLatestComponents(id, query, await readAccess(request)),
    );
  });

  /** Ecosystem breakdown of the latest scan, for the filter dropdown and a chart. */
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/ecosystems" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const access = await readAccess(request);
    const app = await projects.getById(id, access);
    if (!app.latestScanId) return reply.send({ ecosystems: [] });
    return reply.send({
      ecosystems: await projects.listEcosystemsOfScan(app.latestScanId, access),
    });
  });

  /** Full scan history for this project. */
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/scans" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(listScansQuerySchema, request.query, "Query");
    return reply.send(
      await scans.listForInstance(id, query, await readAccess(request)),
    );
  });

  /**
   * Packages this project has shipped at some point but no longer does,
   * each with the build it was last seen in.
   *
   * Separate from the scan-to-scan diff below: this spans the entire retained
   * history rather than two adjacent builds, so a dependency dropped a year ago
   * still shows up.
   */
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/removed-components" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(listRemovedComponentsQuerySchema, request.query, "Query");
    return reply.send(await diff.listRemoved(id, query, await readAccess(request)));
  });

  /**
   * Compare two builds. With no parameters, compares the latest scan against
   * the one immediately before it - the "what changed in this build" default.
   */
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/diff" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(scanDiffQuerySchema, request.query, "Query");
    return reply.send(
      await diff.diff(
        id,
        {
          ...(query.fromScanId ? { fromScanId: query.fromScanId } : {}),
          ...(query.toScanId ? { toScanId: query.toScanId } : {}),
        },
        await readAccess(request),
      ),
    );
  });
}
