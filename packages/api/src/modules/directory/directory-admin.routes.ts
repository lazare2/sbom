import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  approveDirectoryGroupSchema,
  directoryConnectionInputSchema,
  directoryPasswordSignInSchema,
  directoryRulePreviewSchema,
  directorySearchSchema,
  directoryGroupSearchSchema,
  directorySyncRequestSchema,
  directorySyncSettingsSchema,
  directoryDetectRequestSchema,
  directoryTestRequestSchema,
  idParamSchema,
  linkSquadToDirectorySchema,
} from "@sbom/shared";
import { AppError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "../admin/audit.service.js";
import { DirectoryError } from "./connector.js";

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  return { id: user.id, email: user.email, ...(request.apiToken ? { viaToken: request.apiToken.name } : {}) };
}

/** A directory id (AD objectGUID) in the path. */
const DIRECTORY_ID = z.string().trim().regex(/^[0-9a-fA-F-]{32,36}$/, "a directory id");
const groupParamSchema = z.object({ groupId: DIRECTORY_ID });
const directoryIdParamSchema = z.object({ id: DIRECTORY_ID });
const candidatesQuerySchema = z.object({ dismissed: z.enum(["true", "false"]).optional() });

/**
 * Administration > Directory. Usable while the module is off, on purpose: the connection is set
 * up and tested first, and only then switched on.
 */
export async function directoryAdminRoutes(fastify: FastifyInstance): Promise<void> {
  const { directory, directoryLinks, directorySync } = fastify.ctx;

  fastify.get("/", async (_request, reply) => reply.send({ settings: await directory.settings() }));

  fastify.put("/", async (request, reply) => {
    const body = parseOrThrow(directoryConnectionInputSchema, request.body);
    return reply.send({ settings: await directory.save(body, actorOf(request)) });
  });

  /** Connects, signs in and searches once. The saved connection's result is kept for the screen. */
  fastify.put("/password-sign-in", async (request, reply) => {
    const body = parseOrThrow(directoryPasswordSignInSchema, request.body);
    return reply.send({ settings: await directory.setPasswordSignIn(body, actorOf(request)) });
  });

  fastify.post("/detect-base-dn", async (request, reply) => {
    const { connection } = parseOrThrow(directoryDetectRequestSchema, request.body ?? {});
    return reply.send(await directory.detectBaseDn(connection));
  });

  fastify.post("/test", async (request, reply) => {
    const { connection } = parseOrThrow(directoryTestRequestSchema, request.body ?? {});
    return reply.send({ diagnosis: await directory.test(connection) });
  });

  /** Groups to link a squad to. 502 with the reason when the directory cannot answer. */
  fastify.get("/groups", async (request, reply) => {
    const { q } = parseOrThrow(directoryGroupSearchSchema, request.query, "Query");
    try {
      return reply.send({ groups: await directory.findGroups(q) });
    } catch (error) {
      if (error instanceof DirectoryError) {
        throw new AppError({ statusCode: 502, code: `directory_${error.code}`, message: error.message });
      }
      throw error;
    }
  });

  /** People and groups whose names contain q, a page of each, each with its account or squad here. */
  fastify.get("/search", async (request, reply) => {
    const { q, peoplePage, groupsPage } = parseOrThrow(directorySearchSchema, request.query, "Query");
    return reply.send(await directoryLinks.search(q, { peoplePage, groupsPage }));
  });

  /** One person: their groups in the directory and their squads here. */
  fastify.get("/people/:id", async (request, reply) => {
    const { id } = parseOrThrow(directoryIdParamSchema, request.params, "Params");
    return reply.send(await directoryLinks.personDetail(id));
  });

  /** One group: its members, nested groups included, and its squad here. */
  fastify.get("/groups/:id", async (request, reply) => {
    const { id } = parseOrThrow(directoryIdParamSchema, request.params, "Params");
    return reply.send(await directoryLinks.groupDetail(id));
  });

  /** Every squad that takes its members from a directory group. */
  fastify.get("/squad-links", async (_request, reply) => reply.send({ links: await directoryLinks.list() }));

  /** Links a squad to a group (or moves its link to another group). Needs the module on. */
  fastify.put("/squad-links/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { groupId } = parseOrThrow(linkSquadToDirectorySchema, request.body);
    return reply.send({ link: await directoryLinks.link(id, groupId, actorOf(request)) });
  });

  /** Unlinks a squad; its members stay, hand-managed again. */
  fastify.delete("/squad-links/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await directoryLinks.unlink(id, actorOf(request));
    return reply.status(204).send();
  });

  /** Tries a squad-group rule on the directory before it is saved. 502 when the directory cannot answer. */
  fastify.post("/rule/preview", async (request, reply) => {
    const body = parseOrThrow(directoryRulePreviewSchema, request.body);
    return reply.send({ preview: await directoryLinks.previewRule(body) });
  });

  /** Groups the rule found that no squad is linked to. ?dismissed=true: the dismissed ones. */
  fastify.get("/candidates", async (request, reply) => {
    const { dismissed } = parseOrThrow(candidatesQuerySchema, request.query, "Query");
    return reply.send({ candidates: await directoryLinks.candidates(dismissed === "true") });
  });

  /** Makes a waiting group a squad, new or existing, and fills it from the group. */
  fastify.post("/candidates/:groupId/approve", async (request, reply) => {
    const { groupId } = parseOrThrow(groupParamSchema, request.params, "Params");
    const body = parseOrThrow(approveDirectoryGroupSchema, request.body ?? {});
    return reply.send({ link: await directoryLinks.approve(groupId, body, actorOf(request)) });
  });

  fastify.post("/candidates/:groupId/dismiss", async (request, reply) => {
    const { groupId } = parseOrThrow(groupParamSchema, request.params, "Params");
    await directoryLinks.dismiss(groupId, actorOf(request), true);
    return reply.status(204).send();
  });

  fastify.post("/candidates/:groupId/restore", async (request, reply) => {
    const { groupId } = parseOrThrow(groupParamSchema, request.params, "Params");
    await directoryLinks.dismiss(groupId, actorOf(request), false);
    return reply.status(204).send();
  });

  /** The sync's settings, last run and whether one is running. */
  fastify.get("/sync", async (_request, reply) => reply.send({ sync: await directorySync.state() }));

  fastify.put("/sync/settings", async (request, reply) => {
    const body = parseOrThrow(directorySyncSettingsSchema, request.body);
    return reply.send({ sync: await directorySync.updateSettings(body, actorOf(request)) });
  });

  /** What a sync would do now. Changes nothing. 502 when the directory cannot be read. */
  fastify.post("/sync/preview", async (_request, reply) => {
    try {
      return reply.send({ plan: await directorySync.preview() });
    } catch (error) {
      if (error instanceof DirectoryError) {
        throw new AppError({ statusCode: 502, code: `directory_${error.code}`, message: error.message });
      }
      throw error;
    }
  });

  /** Sync now. Held for approval like the nightly run, unless `approve` says the plan was seen. */
  fastify.post("/sync", async (request, reply) => {
    const { approve } = parseOrThrow(directorySyncRequestSchema, request.body ?? {});
    return reply.send({ run: await directorySync.run("manual", actorOf(request), approve) });
  });
}
