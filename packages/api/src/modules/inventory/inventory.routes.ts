import type { FastifyInstance } from "fastify";
import { inventoryQuerySchema } from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";
import { requireScope, selectedScopes } from "../environments/scope.js";

/** What the reader's estate is made of. Read-only, any authenticated user, one estate at a time. */
export async function inventoryRoutes(fastify: FastifyInstance): Promise<void> {
  const { inventory } = fastify.ctx;

  fastify.addHook("preHandler", fastify.requireAuth);

  fastify.get("/report", async (request, reply) => {
    const { limit, environments, ...filter } = parseOrThrow(inventoryQuerySchema, request.query, "Query");
    // Named environments when the page ticks them; otherwise the header's selection, as before.
    const scopes = environments && environments.length > 0 ? await selectedScopes(request, environments) : [await requireScope(request)];
    return reply.send(await inventory.report({ scopes, filter, limit }));
  });
}
