import type { FastifyInstance, FastifyRequest } from "fastify";
import { acceptSuggestionsSchema, buildPackagesSettingsSchema, idParamSchema, type ProjectSource, sourceChoiceSchema, sourceSettingsSchema } from "@sbom/shared";
import { ForbiddenError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";
import type { RouteMeta } from "../openapi/route-catalog.js";
import { projectRoute } from "../projects/project-address.js";
import { leadRoleOf } from "../squads/leads.js";
import { source } from "./index.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

/** A project's source in one environment. Whoever may read the project sees it; leads and administrators choose. */
export async function sourceProjectRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.addHook("preHandler", fastify.requireAuth);
  const { db } = fastify.ctx;

  /** The same people who may accept a risk for the project: its squad lead, its tribe manager, administrators. */
  const roleFor = async (request: FastifyRequest, instanceId: string): Promise<string | null> => {
    const user = getUser(request);
    return user.role === "admin" ? "admin" : leadRoleOf(db, user.id, instanceId);
  };
  const requireRole = async (request: FastifyRequest, instanceId: string): Promise<string> => {
    const role = await roleFor(request, instanceId);
    if (!role) throw new ForbiddenError("Only a lead of this project's squad or tribe, or an administrator, can do this.");
    return role;
  };
  const answer = async (id: string, canChoose: boolean): Promise<ProjectSource> => ({
    ...(await source().service.forInstance(id, canChoose)),
    buildPackages: await source().build.service.forInstance(id, canChoose),
  });
  const path = "/projects/:id/environments/:environment/source";

  projectRoute(fastify, { method: "GET", project: path }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await answer(id, (await roleFor(request, id)) !== null));
  });

  projectRoute(fastify, { method: "PUT", project: `${path}/choice` }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const role = await requireRole(request, id);
    await source().service.choose(id, parseOrThrow(sourceChoiceSchema, request.body), actorOf(request), role);
    return reply.send(await answer(id, true));
  });

  projectRoute(fastify, { method: "POST", project: `${path}/check` }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await requireRole(request, id);
    await source().service.checkNow(id);
    return reply.code(202).send(await answer(id, true));
  });

  projectRoute(fastify, { method: "POST", project: `${path}/build-packages/check` }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await requireRole(request, id);
    await source().build.service.checkNow(id);
    return reply.code(202).send(await answer(id, true));
  });
}

/** Administration > Repositories > Source Packages. */
export async function sourceAdminRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.get("/", async (_request, reply) => reply.send(await source().admin.overview()));

  fastify.put("/settings", async (request, reply) => {
    await source().settings.save(parseOrThrow(sourceSettingsSchema, request.body), actorOf(request));
    return reply.send(await source().admin.overview());
  });

  fastify.get("/attention", async (_request, reply) => reply.send({ builds: await source().admin.attention() }));
  fastify.get("/not-linked", async (_request, reply) => reply.send({ projects: await source().admin.notLinked() }));
  fastify.post("/test", async (_request, reply) => reply.send({ servers: await source().admin.test() }));
  fastify.post("/retry", async (_request, reply) => reply.code(202).send({ builds: await source().service.retryFailed() }));
  fastify.get("/build-packages", async (_request, reply) => reply.send(await source().build.service.overview()));
  fastify.put("/build-packages/settings", async (request, reply) => {
    await source().build.service.save(parseOrThrow(buildPackagesSettingsSchema, request.body).on, actorOf(request));
    return reply.send(await source().build.service.overview());
  });
  fastify.post("/build-packages/again", async (request, reply) => reply.code(202).send({ builds: await source().build.service.readAllAgain(actorOf(request)) }));
  fastify.post("/accept-links", async (request, reply) => {
    const { ids } = parseOrThrow(acceptSuggestionsSchema, request.body);
    return reply.send(await source().admin.acceptMany(ids, actorOf(request)));
  });
}

const PROJECT = "/api/v1/projects/:id/environments/:environment/source";
const ADMIN = "/api/v1/admin/repositories/source";

export const sourceRouteDocs: Readonly<Record<string, RouteMeta>> = {
  [`GET ${PROJECT}`]: {
    summary: "What is known about the current build's source: its state, the lock files, and what an unchecked build leaves out.",
    tag: "Projects",
    auth: "user",
    notes:
      "status.state: checking, read, no_front_end (nothing to read), choose (a lock file must be chosen), no_lock_file, " +
      "different_repository, failed or not_checked. Only read and no_front_end mean the source part is known. status.why says the " +
      "reason in words. gap: the last build whose source was read, and how many packages it had that this one says nothing about.",
  },
  [`PUT ${PROJECT}/choice`]: {
    summary: "Chooses the project's lock files (paths), or none of them (imageOnly).",
    tag: "Projects",
    auth: "user",
    body: sourceChoiceSchema,
    notes:
      "For a lead of the project's squad or tribe, and administrators. Remembered per project and repository, for every environment " +
      "and later builds, and applied to the current builds at once. Audited as source.choice.",
  },
  [`POST ${PROJECT}/check`]: {
    summary: "Reads the current build's source now, or tries again. 202 with the state.",
    tag: "Projects",
    auth: "user",
    notes: "For a lead of the project's squad or tribe, and administrators. 409 while reading is switched off for the project.",
  },
  [`POST ${PROJECT}/build-packages/check`]: {
    summary: "Reads the current build's packages for building only now, and checks them for malware. 202 with the state.",
    tag: "Projects",
    auth: "user",
    notes: "For a lead of the project's squad or tribe, and administrators. Changes nothing else about the build, also when GitLab does not answer.",
  },
  [`GET ${ADMIN}/build-packages`]: {
    summary: "Checking packages used for building only: the switch, how far it is, and current builds per state and environment.",
    tag: "Repositories",
    auth: "admin",
  },
  [`PUT ${ADMIN}/build-packages/settings`]: {
    summary: "Switches checking build packages on or off.",
    tag: "Repositories",
    auth: "admin",
    body: buildPackagesSettingsSchema,
    notes: "Switched on, the current builds are read in the background. Switching off keeps what was stored. Audited as build_packages.settings.",
  },
  [`POST ${ADMIN}/build-packages/again`]: {
    summary: "Reads the build packages of every current build again, slowly and behind new builds. 202 with how many.",
    tag: "Repositories",
    auth: "admin",
    notes: "409 while it, source packages or the malicious check is off. Audited as build_packages.read_again.",
  },
  [`GET ${ADMIN}`]: {
    summary: "The source packages setting (off, chosen, all), the chosen projects, and current builds per state and environment.",
    tag: "Repositories",
    auth: "admin",
  },
  [`PUT ${ADMIN}/settings`]: {
    summary: "Switches reading source packages: off, for chosen projects (projectIds) or for all.",
    tag: "Repositories",
    auth: "admin",
    body: sourceSettingsSchema,
    notes: "Builds from before are not read by themselves. Switching off keeps what was stored. Audited as source.settings.",
  },
  [`GET ${ADMIN}/attention`]: {
    summary: "Current builds that need somebody: choose a lock file, different repository, could not be read.",
    tag: "Repositories",
    auth: "admin",
  },
  [`GET ${ADMIN}/not-linked`]: {
    summary: "Projects not checked because no repository is linked, each with its best proposed link.",
    tag: "Repositories",
    auth: "admin",
  },
  [`POST ${ADMIN}/test`]: {
    summary: "Tries, per server, whether the token may list and download files of a linked repository.",
    tag: "Repositories",
    auth: "admin",
  },
  [`POST ${ADMIN}/retry`]: {
    summary: "Tries every current build again that could not be read. 202 with how many.",
    tag: "Repositories",
    auth: "admin",
  },
  [`POST ${ADMIN}/accept-links`]: {
    summary: "Accepts up to 200 proposed links at once (ids of suggestions).",
    tag: "Repositories",
    auth: "admin",
    body: acceptSuggestionsSchema,
    notes: "One GitLab request each, one after the other. failed lists those not linked, with the reason.",
  },
};
