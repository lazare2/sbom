import type { FastifyInstance, FastifyRequest } from "fastify";
import {
  idParamSchema,
  repositorySearchSchema,
  repositoryServerInputSchema,
  repositoryServerTestSchema,
  repositoryServerUpdateSchema,
} from "@sbom/shared";
import { AppError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";
import { GitlabError } from "./gitlab-client.js";
import type { RepositoryServersService } from "./repositories.service.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

/** A GitLab problem as an HTTP answer: 502 with the step that failed, 429 when GitLab asked to slow down. */
function asHttp(error: unknown): never {
  if (error instanceof GitlabError) {
    throw new AppError({
      statusCode: error.code === "rate_limited" ? 429 : 502,
      code: `repository_${error.code}`,
      message: error.message,
    });
  }
  throw error;
}

/** Administration > Integrations > Repositories: GitLab servers and searching their repositories. */
export function repositoryAdminRoutes(service: () => RepositoryServersService) {
  return async (fastify: FastifyInstance): Promise<void> => {
    fastify.get("/servers", async (_request, reply) => reply.send({ servers: await service().list() }));

    fastify.post("/servers", async (request, reply) => {
      const body = parseOrThrow(repositoryServerInputSchema, request.body);
      return reply.code(201).send({ server: await service().create(body, actorOf(request)) });
    });

    fastify.patch("/servers/:id", async (request, reply) => {
      const { id } = parseOrThrow(idParamSchema, request.params, "Params");
      const body = parseOrThrow(repositoryServerUpdateSchema, request.body);
      return reply.send({ server: await service().update(id, body, actorOf(request)) });
    });

    fastify.delete("/servers/:id", async (request, reply) => {
      const { id } = parseOrThrow(idParamSchema, request.params, "Params");
      await service().remove(id, actorOf(request));
      return reply.code(204).send();
    });

    fastify.post("/servers/test", async (request, reply) => {
      const body = parseOrThrow(repositoryServerTestSchema, request.body ?? {});
      return reply.send({ diagnosis: await service().test(body) });
    });

    // Typing sends a search per pause; the limit stops a stuck page or a script from flooding GitLab.
    fastify.get(
      "/search",
      { config: { rateLimit: { max: 60, timeWindow: "1 minute" } } },
      async (request, reply) => {
        const { server, q, page } = parseOrThrow(repositorySearchSchema, request.query, "Query");
        return reply.send(await service().search(server, q, page).catch(asHttp));
      },
    );
  };
}
