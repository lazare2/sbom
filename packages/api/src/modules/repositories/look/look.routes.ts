import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  idParamSchema,
  linkProbableSchema,
  notThisProjectSchema,
  repositoryListQuerySchema,
  repositoryLookSettingsSchema,
  REPOSITORY_SEARCH_MIN_CHARS,
} from "@sbom/shared";
import { ConflictError } from "../../../lib/errors.js";
import { parseOrThrow } from "../../../lib/validate.js";
import { getUser } from "../../../plugins/auth.plugin.js";
import type { Actor } from "../../admin/audit.service.js";
import type { RouteMeta } from "../../openapi/route-catalog.js";
import { projectRoute } from "../../projects/project-address.js";
import { searchGroups } from "../../secrets/group-scope.js";
import { asHttp } from "../repositories.routes.js";
import { look } from "./index.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

const repositoryParams = z.object({ server: z.string().uuid(), repo: z.coerce.number().int().positive() });
const groupsQuery = z.object({ server: z.string().uuid(), q: z.string().trim().min(REPOSITORY_SEARCH_MIN_CHARS).max(200) });

/** Administration > Repositories, and its settings under GitLab. Administrators only. */
export async function lookAdminRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.get("/", async (_request, reply) => reply.send(await look().list.status()));

  fastify.put("/settings", async (request, reply) => {
    await look().settings.save(parseOrThrow(repositoryLookSettingsSchema, request.body), actorOf(request));
    void look().rounds.tick();
    return reply.send(await look().list.status());
  });

  fastify.post("/run", async (request, reply) => {
    if ((await look().settings.get()).mode === "off") throw new ConflictError("Looking at repositories is switched off.");
    await look().rounds.lookNow(actorOf(request));
    return reply.code(202).send(await look().list.status());
  });

  fastify.post("/stop", async (request, reply) => {
    await look().rounds.stopNow(actorOf(request));
    return reply.send(await look().list.status());
  });

  fastify.get("/list", async (request, reply) => reply.send(await look().list.list(parseOrThrow(repositoryListQuerySchema, request.query, "Query"))));

  fastify.get("/list/:server/:repo", async (request, reply) => {
    const { server, repo } = parseOrThrow(repositoryParams, request.params, "Params");
    return reply.send(await look().list.details(server, repo));
  });

  fastify.get("/groups", { config: { rateLimit: { max: 60, timeWindow: "1 minute" } } }, async (request, reply) => {
    const { server, q } = parseOrThrow(groupsQuery, request.query, "Query");
    const groups = await look().servers.connection(server).then((target) => searchGroups(target, q)).catch(asHttp);
    return reply.send({ groups });
  });

  fastify.get("/tokens", async (_request, reply) => reply.send({ tokens: await look().list.tokenNotices() }));

  fastify.post("/link", async (request, reply) => reply.send(await look().list.linkProbable(parseOrThrow(linkProbableSchema, request.body).items, actorOf(request))));

  fastify.post("/not-this", async (request, reply) => {
    await look().list.notThis(parseOrThrow(notThisProjectSchema, request.body), actorOf(request));
    return reply.code(204).send();
  });
}

/** What a project's own repositories start from: for everybody who may read the project. */
export async function lookProjectRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.addHook("preHandler", fastify.requireAuth);
  projectRoute(fastify, { method: "GET", project: "/projects/:id/environments/:environment/dockerfiles" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await look().list.ofProject(id));
  });
}

const admin = { tag: "Repositories", auth: "admin" as const };
export const lookRouteDocs: Record<string, RouteMeta> = {
  "GET /api/v1/admin/repositories/look": {
    ...admin,
    summary: "How the look at repositories stands: settings, each server's round, the counts, and whether links were looked for.",
    notes: "links.known false: repositories without a link are \"not known yet\" instead of \"no sign of a check\", and why says why.",
  },
  "PUT /api/v1/admin/repositories/look/settings": {
    ...admin,
    summary: "Which repositories are looked at (off, chosen groups, all), personal ones, and the time window.",
    body: repositoryLookSettingsSchema,
    notes: "Linked repositories are always looked at while it is on. Off keeps what was found. Audited as repository_look.settings.",
  },
  "POST /api/v1/admin/repositories/look/run": { ...admin, summary: "Starts a round now, outside the time window too. 202; 409 while it is switched off." },
  "POST /api/v1/admin/repositories/look/stop": { ...admin, summary: "Ends the running round. What was read stays; the next round reads the rest." },
  "GET /api/v1/admin/repositories/look/list": {
    ...admin,
    summary: "Repositories with who checks them, their languages, base images and PHP version, a page at a time.",
   
    notes: "show: checked, linked, probably, none, unknown, waiting (not looked at yet) or gone (no longer looked at). ended=true: a base image is out of support. state null means not looked at yet.",
  },
  "GET /api/v1/admin/repositories/look/list/:server/:repo": { ...admin, summary: "One repository in full: branch, commit, why it is incomplete or could not be read." },
  "GET /api/v1/admin/repositories/look/groups": { ...admin, summary: "GitLab groups by a part of their name, to choose which repositories are looked at." },
  "GET /api/v1/admin/repositories/look/tokens": { ...admin, summary: "GitLab tokens that were refused or expire within 30 days. Never a token.", notes: "From the last round or connection test; asks GitLab nothing." },
  "POST /api/v1/admin/repositories/look/link": { ...admin, summary: "Links repositories to the projects that probably use them, 200 at most.", body: linkProbableSchema },
  "POST /api/v1/admin/repositories/look/not-this": { ...admin, summary: "Says a repository is not this project's: the pair is not proposed again.", body: notThisProjectSchema },
  "GET /api/v1/projects/:id/environments/:environment/dockerfiles": {
    summary: "What the Dockerfiles in the project's own repositories start from.",
    tag: "Repositories",
    auth: "user",
    notes: "From the default branch, so it is what the repository asks for, not what runs. state not_read, waiting: nothing is known.",
  },
};
