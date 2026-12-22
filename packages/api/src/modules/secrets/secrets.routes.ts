import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  secretDecisionSchema,
  secretFindingsQuerySchema,
  secretListQuerySchema,
  secretRulesSchema,
  secretScanningConfigSchema,
  secretTrendsQuerySchema,
  setSecretScanningSchema,
} from "@sbom/shared";
import { ForbiddenError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";
import { readAccess } from "../environments/scope.js";
import type { SecretReader, SecretsReadService } from "./secrets-read.service.js";
import type { SecretScanningService } from "./secrets.service.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

const idParams = z.object({ id: z.string().uuid() });
const mineQuery = z.object({ mine: z.enum(["1", "0"]).optional() });

/** Administration > Security > Secret Scanning: the switch, the settings, gitleaks and git. */
export function secretScanningAdminRoutes(service: () => SecretScanningService) {
  return async (fastify: FastifyInstance): Promise<void> => {
    fastify.get("/", async (_request, reply) => reply.send(await service().settings()));

    fastify.put("/enabled", async (request, reply) => {
      const { enabled } = parseOrThrow(setSecretScanningSchema, request.body);
      await service().setEnabled(enabled, actorOf(request));
      return reply.send(await service().settings());
    });

    fastify.put("/config", async (request, reply) => {
      const config = parseOrThrow(secretScanningConfigSchema, request.body);
      await service().setConfig(config, actorOf(request));
      return reply.send(await service().settings());
    });

    fastify.get("/rules", async (_request, reply) => reply.send(await service().rulesState()));

    fastify.put("/rules", async (request, reply) => {
      const rules = parseOrThrow(secretRulesSchema, request.body);
      await service().setRules(rules, actorOf(request));
      return reply.send(await service().rulesState());
    });

    /** What the rules would hide, before saving them. */
    fastify.post("/rules/preview", async (request, reply) => {
      const rules = parseOrThrow(secretRulesSchema, request.body);
      return reply.send(await service().previewRules(rules));
    });

    fastify.post("/scan-all", async (request, reply) => {
      const queued = await service().scanAll(actorOf(request));
      return reply.code(202).send({ queued });
    });
  };
}

/** Whether the Secrets area is there for this person. Not gated: it answers "off" too. */
export function secretsAccessRoutes(service: () => SecretScanningService) {
  return async (fastify: FastifyInstance): Promise<void> => {
    // Not behind the module gate, so the session check is this plugin's own.
    fastify.addHook("preHandler", fastify.requireAuth);
    fastify.get("/", async (request, reply) => {
      const user = getUser(request);
      return reply.send(await service().access({ id: user.id, email: user.email, role: user.role }));
    });
  };
}

/** The Secrets area. Every answer holds only what this person may see. */
export function secretsRoutes(service: () => SecretScanningService, read: () => SecretsReadService) {
  return async (fastify: FastifyInstance): Promise<void> => {
    async function reader(request: FastifyRequest): Promise<SecretReader> {
      const user = getUser(request);
      const viewer = { id: user.id, email: user.email, role: user.role };
      const access = await service().access(viewer);
      if (!access.canSee) throw new ForbiddenError("Secret findings are not shown to your role. An administrator can change this.");
      return { viewer, access: await readAccess(request) };
    }

    fastify.get("/overview", async (request, reply) => {
      const { mine } = parseOrThrow(mineQuery, request.query);
      return reply.send(await read().overview(await reader(request), mine === "1"));
    });

    fastify.get("/trends", async (request, reply) => {
      const query = parseOrThrow(secretTrendsQuerySchema, request.query);
      return reply.send(await read().trends(await reader(request), query));
    });

    fastify.get("/findings", async (request, reply) => {
      const query = parseOrThrow(secretFindingsQuerySchema, request.query);
      return reply.send(await read().findings(await reader(request), query));
    });

    fastify.get("/findings/:id", async (request, reply) => {
      const { id } = parseOrThrow(idParams, request.params);
      return reply.send(await read().finding(await reader(request), id));
    });

    fastify.put("/findings/:id/decision", async (request, reply) => {
      const { id } = parseOrThrow(idParams, request.params);
      const decision = parseOrThrow(secretDecisionSchema, request.body);
      return reply.send(await read().decide(await reader(request), id, decision, actorOf(request)));
    });

    fastify.get("/projects", async (request, reply) => {
      const query = parseOrThrow(secretListQuerySchema, request.query);
      return reply.send(await read().projects(await reader(request), query));
    });

    fastify.get("/projects/:id", async (request, reply) => {
      const { id } = parseOrThrow(idParams, request.params);
      return reply.send(await read().project(await reader(request), id));
    });

    /** Scanning on demand is for administrators: a scan reads the whole repository from GitLab. */
    function adminOnly(request: FastifyRequest): void {
      if (getUser(request).role !== "admin") throw new ForbiddenError("Only administrators can start a scan.");
    }

    fastify.post("/projects/:id/scan", async (request, reply) => {
      adminOnly(request);
      const { id } = parseOrThrow(idParams, request.params);
      const queued = await read().scanProject(await reader(request), id, actorOf(request));
      return reply.code(202).send({ queued });
    });

    fastify.get("/repositories", async (request, reply) => {
      const query = parseOrThrow(secretListQuerySchema, request.query);
      return reply.send(await read().repositories(await reader(request), query));
    });

    fastify.post("/repositories/:id/scan", async (request, reply) => {
      adminOnly(request);
      const { id } = parseOrThrow(idParams, request.params);
      const queued = await read().scanRepository(await reader(request), id, actorOf(request));
      return reply.code(202).send({ queued });
    });
  };
}
