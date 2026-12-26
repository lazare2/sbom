import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  chooseRepositoriesSchema,
  findingsQuerySchema,
  packageRowsQuerySchema,
  repositoryMaliciousSeenSchema,
  repositoryPackageListQuerySchema,
  repositoryPackagesSettingsSchema,
} from "@sbom/shared";
import { parseOrThrow } from "../../../lib/validate.js";
import { getUser } from "../../../plugins/auth.plugin.js";
import type { Actor } from "../../admin/audit.service.js";
import type { RouteMeta } from "../../openapi/route-catalog.js";
import { VulnScanningDisabledError } from "../../vulnerabilities/vulnerability.routes.js";
import { look } from "../look/index.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

const params = z.object({ server: z.string().uuid(), repo: z.coerce.number().int().positive() });

/** Packages of repositories no project checks. Administrators only. */
export async function packagesAdminRoutes(fastify: FastifyInstance): Promise<void> {
  const of = (request: FastifyRequest) => {
    const { server, repo } = parseOrThrow(params, request.params, "Params");
    return { serverId: server, repoId: repo };
  };
  const scanning = async () => {
    if (!(await fastify.ctx.settings.vulnScanningEnabled())) throw new VulnScanningDisabledError();
  };

  fastify.get("/", async (_request, reply) => reply.send(await look().packages.status()));

  fastify.put("/settings", async (request, reply) => {
    await look().packages.save(parseOrThrow(repositoryPackagesSettingsSchema, request.body), actorOf(request));
    return reply.send(await look().packages.status());
  });

  fastify.post("/choose", async (request, reply) => {
    const { action, items } = parseOrThrow(chooseRepositoriesSchema, request.body);
    return reply.send(await look().packages[action === "read" ? "choose" : "stop"](items, actorOf(request)));
  });

  fastify.post("/choose-all", async (request, reply) => reply.send(await look().packages.chooseAll(actorOf(request))));

  fastify.get("/notices", async (_request, reply) => reply.send(await look().packages.notices()));

  fastify.get("/:server/:repo", async (request, reply) => {
    const { serverId, repoId } = of(request);
    return reply.send(await look().list.packagesOf(serverId, repoId));
  });

  fastify.get("/:server/:repo/list", async (request, reply) => {
    const { serverId, repoId } = of(request);
    return reply.send(await look().packages.list(serverId, repoId, parseOrThrow(repositoryPackageListQuerySchema, request.query, "Query")));
  });

  fastify.get("/:server/:repo/vulnerabilities", async (request, reply) => {
    await scanning();
    return reply.send(await fastify.ctx.vulnerabilities.findingsForRepository(of(request), parseOrThrow(findingsQuerySchema, request.query, "Query")));
  });

  fastify.get("/:server/:repo/vulnerabilities/by-package", async (request, reply) => {
    await scanning();
    return reply.send({ report: await fastify.ctx.vulnerabilities.packageRowsForRepository(of(request), parseOrThrow(packageRowsQuerySchema, request.query, "Query")) });
  });

  fastify.post("/:server/:repo/again", async (request, reply) => {
    const { serverId, repoId } = of(request);
    await look().packages.again(serverId, repoId, actorOf(request));
    return reply.code(204).send();
  });

  fastify.post("/:server/:repo/seen", async (request, reply) => {
    const { serverId, repoId } = of(request);
    const { componentId, buildOnly, note } = parseOrThrow(repositoryMaliciousSeenSchema, request.body);
    await look().packages.seen(serverId, repoId, componentId, buildOnly, note || null, actorOf(request));
    return reply.code(204).send();
  });
}

const admin = { tag: "Repositories", auth: "admin" as const };
const AT = "/api/v1/admin/repositories/packages";
export const packagesRouteDocs: Record<string, RouteMeta> = {
  [`GET ${AT}`]: {
    ...admin,
    summary: "How reading the packages of repositories stands: the setting, how many are read, and how many packages only repositories have.",
    notes: "onlyInRepositories, checked and askedXray are never part of any figure about projects.",
  },
  [`PUT ${AT}/settings`]: {
    ...admin,
    summary: "Whose packages are read: off, chosen repositories, or every one with no sign of a check.",
    body: repositoryPackagesSettingsSchema,
    notes: "409 while the look at repositories is off: both happen in one round. Off keeps what was read. Audited as repository_packages.settings.",
  },
  [`POST ${AT}/choose`]: {
    ...admin,
    summary: "Reads the packages of these repositories (read), or stops reading them (stop). 500 at most.",
    body: chooseRepositoriesSchema,
    notes: "Only repositories with no sign of a check are taken; refused names the others. After stop the result stays for 30 days.",
  },
  [`POST ${AT}/choose-all`]: { ...admin, summary: "Reads the packages of every repository that has no sign of a check now." },
  [`GET ${AT}/notices`]: { ...admin, summary: "What needs somebody: malicious packages nobody has seen, and repositories with an unreadable lock file." },
  [`GET ${AT}/:server/:repo`]: {
    ...admin,
    summary: "One repository's packages in short: counts, lock files, malicious packages, and why something is missing.",
    notes: "notChecked and maliciousNotChecked: packages nothing has checked yet, so the counts can still grow.",
  },
  [`GET ${AT}/:server/:repo/list`]: { ...admin, summary: "Its packages with the lock files that name them, a page at a time." },
  [`GET ${AT}/:server/:repo/vulnerabilities`]: { ...admin, summary: "Its vulnerabilities one by one, with the same filters as a project's." },
  [`GET ${AT}/:server/:repo/vulnerabilities/by-package`]: { ...admin, summary: "The same as one row per package and next step." },
  [`POST ${AT}/:server/:repo/again`]: { ...admin, summary: "Reads its lock files again in the running or next round. 409 when its packages are not read." },
  [`POST ${AT}/:server/:repo/seen`]: { ...admin, summary: "Notes that somebody saw a malicious package: it leaves the notices.", body: repositoryMaliciousSeenSchema },
};
