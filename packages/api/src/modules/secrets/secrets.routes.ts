import type { FastifyInstance, FastifyRequest } from "fastify";
import { setSecretScanningSchema } from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";
import type { SecretScanningService } from "./secrets.service.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

/** Administration > Security > Secret Scanning: the switch, and whether gitleaks is installed. */
export function secretScanningAdminRoutes(service: () => SecretScanningService) {
  return async (fastify: FastifyInstance): Promise<void> => {
    fastify.get("/", async (_request, reply) => reply.send(await service().settings()));

    fastify.put("/enabled", async (request, reply) => {
      const { enabled } = parseOrThrow(setSecretScanningSchema, request.body);
      await service().setEnabled(enabled, actorOf(request));
      return reply.send(await service().settings());
    });
  };
}
