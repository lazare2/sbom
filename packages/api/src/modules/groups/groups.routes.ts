import { optionalScope, readAccess, requireScope } from "../environments/scope.js";
import type { FastifyInstance } from "fastify";
import { idParamSchema, listGroupAdvisoriesQuerySchema, listGroupsQuerySchema } from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";

/**
 * Read-only group endpoints.
 *
 * Behind `requireAuth` but not `requireAdmin`, matching the projects module: any signed-in
 * user can read every group and its membership. There is deliberately no per-group visibility
 * - groups describe the estate rather than partition access to it, and a group nobody outside
 * its members can see would make "which of our projects are public facing" unanswerable
 * by the person most likely to ask.
 */
export async function groupRoutes(fastify: FastifyInstance): Promise<void> {
  const { groups } = fastify.ctx;

  fastify.addHook("preHandler", fastify.requireAuth);

  fastify.get("/", async (request, reply) => {
    const query = parseOrThrow(listGroupsQuerySchema, request.query, "Query");
    // Groups are platform-wide: the list needs no environment. Naming one adds its figures.
    const scope = await optionalScope(request);
    const access = await readAccess(request);
    return reply.send(await groups.list(query, scope?.visibility ?? access.projects, scope?.id ?? null));
  });

  fastify.get("/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    // Members and figures are the group's instances in the named environment; without one,
    // every instance, and no group-wide figures (they would add environments up).
    const scope = await optionalScope(request);
    return reply.send({ group: await groups.getById(id, await readAccess(request), scope?.id ?? null) });
  });

  /**
   * The group's distinct advisories, each with how many members it reaches.
   *
   * Paginated separately from the group itself: a large group can carry thousands of
   * advisories, and the detail response has to stay small enough to render a header from.
   */
  fastify.get("/:id/advisories", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(listGroupAdvisoriesQuerySchema, request.query, "Query");
    return reply.send(
      await groups.listAdvisories(id, query, await readAccess(request), (await requireScope(request)).id),
    );
  });
}
