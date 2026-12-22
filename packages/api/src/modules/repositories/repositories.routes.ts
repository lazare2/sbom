import type { FastifyInstance, FastifyRequest } from "fastify";
import {
  idParamSchema,
  linkRepositorySchema,
  repositoryCheckSettingsSchema,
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
import type { RepositoryCheckService } from "./check.service.js";
import type { RepositoryLinksService } from "./links.service.js";
import type { RepositoryServersService } from "./repositories.service.js";
import { z } from "zod";

const projectQuerySchema = z.object({ q: z.string().trim().min(1).max(255) });
const suggestionQuerySchema = z.object({ project: z.string().uuid().optional() });
const projectParamSchema = z.object({ projectId: z.string().uuid() });

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

/** A GitLab problem as an HTTP answer: 502 with the step that failed, 429 when GitLab asked to slow down. */
export function asHttp(error: unknown): never {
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
export function repositoryAdminRoutes(
  service: () => RepositoryServersService,
  links: () => RepositoryLinksService,
  check: () => RepositoryCheckService,
) {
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
        const found = await service().search(server, q, page).catch(asHttp);
        return reply.send({ ...found, items: await links().withLinks(server, found.items) });
      },
    );

    // ---- links between projects and repositories ----------------------------------------------

    fastify.get("/projects", async (request, reply) => {
      const { q } = parseOrThrow(projectQuerySchema, request.query, "Query");
      return reply.send({ projects: await links().findProjects(q) });
    });

    fastify.get("/links/:projectId", async (request, reply) => {
      const { projectId } = parseOrThrow(projectParamSchema, request.params, "Params");
      return reply.send({ links: await links().forProject(projectId) });
    });

    fastify.post("/links", async (request, reply) => {
      const body = parseOrThrow(linkRepositorySchema, request.body);
      return reply.code(201).send({ link: await links().link(body, actorOf(request)).catch(asHttp) });
    });

    fastify.delete("/links/:id", async (request, reply) => {
      const { id } = parseOrThrow(idParamSchema, request.params, "Params");
      await links().unlink(id, actorOf(request));
      return reply.code(204).send();
    });

    fastify.get("/suggestions", async (request, reply) => {
      const { project } = parseOrThrow(suggestionQuerySchema, request.query, "Query");
      return reply.send({ suggestions: await links().suggestions(project), scan: links().scanStatus() });
    });

    fastify.get("/two-repositories", async (_request, reply) => reply.send({ projects: await links().twoRepositories() }));

    // ---- the scheduled check --------------------------------------------------------------------

    fastify.get("/check", async (_request, reply) =>
      reply.send({ ...(await check().status()), problems: await check().problems() }),
    );

    fastify.put("/check/settings", async (request, reply) => {
      const body = parseOrThrow(repositoryCheckSettingsSchema, request.body);
      return reply.send(await check().saveSettings(body, actorOf(request)));
    });

    fastify.post("/check/run", async (request, reply) => {
      check().startNow(actorOf(request));
      return reply.code(202).send(await check().status());
    });

    fastify.post("/suggestions/scan", async (_request, reply) => reply.code(202).send({ scan: links().startScan() }));

    fastify.post("/suggestions/:id/accept", async (request, reply) => {
      const { id } = parseOrThrow(idParamSchema, request.params, "Params");
      return reply.send({ link: await links().accept(id, actorOf(request)).catch(asHttp) });
    });

    fastify.post("/suggestions/:id/dismiss", async (request, reply) => {
      const { id } = parseOrThrow(idParamSchema, request.params, "Params");
      await links().dismiss(id, actorOf(request));
      return reply.code(204).send();
    });
  };
}
