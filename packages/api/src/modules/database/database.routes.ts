import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { databaseCertificateSchema, databaseConnectionSchema, databaseMoveSchema, databaseTestSchema } from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

const nameParamSchema = z.object({ name: z.string().regex(/^sbom_old_\d{14}$/) });

/** Administration > Database. */
export async function databaseAdminRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.addHook("preHandler", fastify.requireAdmin);
  const { database } = fastify.ctx;

  fastify.get("/", async () => database.status());
  fastify.post("/test", async (request) => database.test(parseOrThrow(databaseTestSchema, request.body ?? {}).connection));
  fastify.post("/certificate", async (request) => database.certificate(parseOrThrow(databaseCertificateSchema, request.body)));
  fastify.put("/connection", async (request) => database.changeConnection(parseOrThrow(databaseConnectionSchema, request.body), actorOf(request)));
  fastify.post("/move", async (request, reply) =>
    reply.status(202).send(await database.requestMove(parseOrThrow(databaseMoveSchema, request.body), actorOf(request))),
  );
  fastify.delete("/previous/:name", async (request, reply) => {
    await database.deletePrevious(parseOrThrow(nameParamSchema, request.params).name, actorOf(request));
    return reply.status(204).send();
  });
}
