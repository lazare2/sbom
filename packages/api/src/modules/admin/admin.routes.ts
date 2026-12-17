import { sql } from "drizzle-orm";
import { rowsOf, type Row } from "../../lib/rows.js";
import { UNRESTRICTED_READ } from "../environments/environment.service.js";
import { readAccess, requireScope } from "../environments/scope.js";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import {
  attributeDefinitionSchema,
  confirmProjectRequestSchema,
  createProjectRequestSchema,
  createGroupRequestSchema,
  createIngestTokenRequestSchema,
  updateIngestTokenRequestSchema,
  projectScansQuerySchema,
  type ProjectScansResponse,
  createSquadSchema,
  createTribeSchema,
  setTribeProjectsSchema,
  setTribeSquadsSchema,
  setTribeManagersSchema,
  setUserRolesSchema,
  updateRoleLabelsSchema,
  squadSettingsSchema,
  updateTribeSchema,
  createUserRequestSchema,
  idParamSchema,
  listApiErrorsQuerySchema,
  listAccessRequestsQuerySchema,
  signInQuerySchema,
  listAuditLogQuerySchema,
  listUsersQuerySchema,
  mergeProjectRequestSchema,
  resetUserPasswordRequestSchema,
  setGroupMembersRequestSchema,
  setSignInMethodSchema,
  setSquadAccessSchema,
  setSquadMembersSchema,
  setSquadLeadSchema,
  uuidSchema,
  setUserSquadsSchema,
  updateSquadSchema,
  oidcConnectionInputSchema,
  previewUserProjectAccessSchema,
  resolveAccessRequestSchema,
  setUserProjectAccessSchema,
  testOidcConnectionSchema,
  tokenDeleteQuerySchema,
  OIDC_CALLBACK_PATH,
  type OidcDiagnosis,
  updateGroupRequestSchema,
  updateProjectInstanceRequestSchema,
  updateProjectRequestSchema,
  updateAttributeDefinitionSchema,
  updateUserRequestSchema,
  updatePlatformSettingsSchema,
  attentionSettingsSchema,
  severityDisplaySchema,
} from "@sbom/shared";
import { ConflictError, NotFoundError } from "../../lib/errors.js";
import { parseOrThrow } from "../../lib/validate.js";
import { instanceOf, projectRoute, toInstance } from "../projects/project-address.js";
import { getUser } from "../../plugins/auth.plugin.js";
import type { Actor } from "./audit.service.js";
import { OidcClient } from "../../services/auth/oidc-client.js";

/** The acting admin, denormalised onto every audit row this request writes. */
const squadMemberParamsSchema = z.object({ id: uuidSchema, userId: uuidSchema });

function actorOf(request: FastifyRequest): Actor {
  const user = getUser(request);
  // The token, when one authenticated this request rather than a browser session. See the
  // note on `Actor.viaToken`.
  return {
    id: user.id,
    email: user.email,
    ...(request.apiToken ? { viaToken: request.apiToken.name } : {}),
  };
}

/**
 * Batch size for one backfill pass.
 *
 * Bounded at both ends: a floor of 1 so a caller can step through one scan at a time while
 * diagnosing, and a ceiling of 2000 because each scan means a blob read plus a full JSON parse
 * and an unbounded limit turns an admin click into an hour-long request.
 */
const backfillSbomSchema = z.object({
  limit: z.coerce.number().int().min(1).max(2000).default(200),
});

const aliasBodySchema = z.object({
  aliasName: z
    .string()
    .trim()
    .min(1)
    .max(255)
    .regex(/^[^\p{C}]+$/u, "must not contain control characters"),
});

/**
 * Admin write API.
 *
 * Every route in this plugin sits behind `requireAdmin`, applied once as a
 * scope-wide hook rather than per route. That ordering is deliberate: a new
 * endpoint added to this file is protected by default, whereas a per-route
 * `preHandler` is protected only if the author remembered.
 */
export async function adminRoutes(fastify: FastifyInstance): Promise<void> {
  const {
    adminUsers,
    accessRequests,
    signInLog,
    apiTokens,
    environments,
    projectAccess,
    adminProjects,
    adminGroups,
    squads,
    tribes,
    roles,
    adminScans,
    attributeDefinitions,
    audit,
    apiErrors,
    ingestTokens,
    sbomBackfill,
    settings,
    config,
  } = fastify.ctx;

  fastify.addHook("preHandler", fastify.requireAdmin);

  // -------------------------------------------------------------------------
  // Users
  // -------------------------------------------------------------------------

  fastify.get("/users", async (request, reply) => {
    const query = parseOrThrow(listUsersQuerySchema, request.query, "Query");
    return reply.send(await adminUsers.list(query));
  });

  fastify.get("/users/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send({ user: await adminUsers.getById(id) });
  });

  /**
   * 201 with the generated password in the body. It is shown once and never
   * retrievable again - the plaintext is not stored, only its argon2 hash.
   */
  fastify.post("/users", async (request, reply) => {
    const body = parseOrThrow(createUserRequestSchema, request.body);
    const created = await adminUsers.create(body, actorOf(request));
    return reply.status(201).send(created);
  });

  fastify.patch("/users/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateUserRequestSchema, request.body);
    return reply.send({ user: await adminUsers.update(id, body, actorOf(request)) });
  });

  fastify.post("/users/:id/reset-password", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(resetUserPasswordRequestSchema, request.body ?? {});
    return reply.send(await adminUsers.resetPassword(id, body, actorOf(request)));
  });

  /**
   * Convert an account between a local password and the directory.
   *
   * The one check that lives here rather than in the service: converting *to* the directory
   * while no sign-on connection is switched on would produce an account with no password and
   * no provider to authenticate it -- locked out, with nothing on any screen to say why. The
   * service deliberately does not read settings, so the guard sits at the edge that already
   * holds them.
   *
   * Converting the other way is always allowed. If the directory has just broken, that is
   * exactly the moment somebody needs a password issued.
   */
  fastify.post("/users/:id/sign-in-method", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setSignInMethodSchema, request.body ?? {});

    if (body.method === "directory" && !(await settings.oidcEnabled())) {
      throw new ConflictError(
        "Single sign-on is not switched on, so an account converted to it could not sign in. " +
          "Configure and enable it on the Authentication page first.",
      );
    }

    return reply.send(await adminUsers.setSignInMethod(id, body, actorOf(request)));
  });

  fastify.delete("/users/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await adminUsers.remove(id, actorOf(request));
    return reply.status(204).send();
  });

  /**
   * Which groups and projects a read-only account may see. A project's grant covers every
   * environment it is deployed to.
   *
   * Read back even for administrators, whose grants are stored and
   * simply not consulted while the role is `admin` - hiding them would mean an admin screen
   * that shows nothing for an admin, and a later demotion to a read-only role that hands
   * over whatever happened to be stored without anybody having reviewed it.
   */
  const readUserAccess = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await adminUsers.getById(id);
    return reply.send(await projectAccess.forUser(id));
  };

  const setUserAccess = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setUserProjectAccessSchema, request.body);
    await adminUsers.getById(id);

    /*
      Unknown ids are refused rather than dropped: a checklist that comes back with a box
      unticked and no explanation reads as the save having failed for some other reason.

      Both lists are checked even when `restricted` is false. The grants are stored either
      way so that switching the account back to restricted restores what it had, and storing
      an id that names nothing would make that restoration quietly incomplete.
    */
    if (body.groupIds.length > 0 || body.projectIds.length > 0) {
      const found = await projectAccess.countKnown(body.groupIds, body.projectIds);
      if (found.groups !== body.groupIds.length) throw new NotFoundError("Group");
      if (found.projects !== body.projectIds.length) throw new NotFoundError("Project");
    }

    const before = await projectAccess.forUser(id);
    await projectAccess.setForUser(id, body);
    const after = await projectAccess.forUser(id);

    await audit.record({
      actor: actorOf(request),
      action: "user.project_access_set",
      targetType: "user",
      targetId: id,
      /*
        Ids and counts, never names -- a group can be renamed and the trail still has to say
        which one was granted. `visible` is the figure that makes the row answerable months
        later: "three groups" does not say whether somebody was given four services or forty.
      */
      metadata: {
        restricted: { from: before.restricted, to: after.restricted },
        groupIds: { from: before.groupIds, to: after.groupIds },
        projectIds: { from: before.projectIds, to: after.projectIds },
        visible: { from: before.visibleProjectCount, to: after.visibleProjectCount },
      },
    });

    return reply.send(after);
  };

  /**
   * What a candidate grant set would reach, scored before anybody saves it.
   *
   * A POST that writes nothing and records no audit row: the candidate is two lists and does
   * not fit in a query string, but scoring it is a read. The screen calls this as boxes are
   * ticked, so a grant that reaches nothing says so while it can still be corrected. Before
   * this existed the stored figure only moved after the write, which made a correct grant
   * indistinguishable from a failed one until the modal was reopened.
   */
  const previewUserAccess = async (request: FastifyRequest, reply: FastifyReply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(previewUserProjectAccessSchema, request.body);
    await adminUsers.getById(id);

    // Null means the squads are not being edited: untouched means "as stored", not "on none".
    const squadIds = body.squadIds ?? (await projectAccess.squadIdsForUser(id));

    return reply.send(await projectAccess.preview(body, squadIds));
  };

  fastify.get("/users/:id/project-access", readUserAccess);
  fastify.put("/users/:id/project-access", setUserAccess);
  fastify.post("/users/:id/project-access/preview", previewUserAccess);

  /** The squads one account is on. */
  fastify.get("/users/:id/squads", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await adminUsers.getById(id);
    return reply.send({ squads: await squads.forUser(id) });
  });

  /**
   * Sets one account's squads from the account's side.
   *
   * The same rows the squad screen edits, reached from the other end, because the two questions
   * arrive from different places: "who is on Payments" is asked on the squad, "what should this
   * new colleague be on" is asked on the person. PUT for the reason the other grant routes are.
   */
  fastify.put("/users/:id/squads", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setUserSquadsSchema, request.body);
    await adminUsers.getById(id);
    await squads.setForUser(id, body.squadIds, actorOf(request));
    return reply.send({ squads: await squads.forUser(id) });
  });

  // -------------------------------------------------------------------------
  // Squads
  // -------------------------------------------------------------------------

  fastify.get("/squads", async (_request, reply) => {
    return reply.send({ squads: await squads.list() });
  });

  /** Squad-wide rules: today, whether every squad must sit under a tribe. */
  fastify.get("/squads/settings", async (_request, reply) => {
    return reply.send({ settings: await squads.getSettings() });
  });

  fastify.put("/squads/settings", async (request, reply) => {
    const body = parseOrThrow(squadSettingsSchema, request.body);
    return reply.send({ settings: await squads.updateSettings(body, actorOf(request)) });
  });

  fastify.get("/squads/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send({ squad: await squads.get(id) });
  });

  fastify.post("/squads", async (request, reply) => {
    const body = parseOrThrow(createSquadSchema, request.body);
    return reply.status(201).send({ squad: await squads.create(body, actorOf(request)) });
  });

  fastify.patch("/squads/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateSquadSchema, request.body);
    return reply.send({ squad: await squads.update(id, body, actorOf(request)) });
  });

  fastify.delete("/squads/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await squads.remove(id, actorOf(request));
    return reply.status(204).send();
  });

  /** The complete member list. PUT, not PATCH: the screen edits a checklist and knows the whole. */
  fastify.put("/squads/:id/members", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setSquadMembersSchema, request.body);
    return reply.send({ squad: await squads.setMembers(id, body.userIds, actorOf(request)) });
  });

  /** One member's "Team lead" tick box. Its own call, so ticking one never resends the list. */
  fastify.put("/squads/:id/members/:userId/lead", async (request, reply) => {
    const { id, userId } = parseOrThrow(squadMemberParamsSchema, request.params, "Params");
    const { isLead } = parseOrThrow(setSquadLeadSchema, request.body);
    return reply.send({ squad: await squads.setLead(id, userId, isLead, actorOf(request)) });
  });

  /** The complete grant set: groups and individual projects, across any environment. */
  fastify.put("/squads/:id/access", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setSquadAccessSchema, request.body);
    return reply.send({ squad: await squads.setAccess(id, body, actorOf(request)) });
  });

  // -------------------------------------------------------------------------
  // Tribes
  // -------------------------------------------------------------------------

  fastify.get("/tribes", async (_request, reply) => {
    return reply.send({ tribes: await tribes.list() });
  });

  fastify.get("/tribes/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send({ tribe: await tribes.get(id) });
  });

  fastify.post("/tribes", async (request, reply) => {
    const body = parseOrThrow(createTribeSchema, request.body);
    return reply.status(201).send({ tribe: await tribes.create(body, actorOf(request)) });
  });

  fastify.patch("/tribes/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateTribeSchema, request.body);
    return reply.send({ tribe: await tribes.update(id, body, actorOf(request)) });
  });

  fastify.delete("/tribes/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    await tribes.remove(id, actorOf(request));
    return reply.status(204).send();
  });

  /** The complete list of squads under the tribe. */
  fastify.put("/tribes/:id/squads", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setTribeSquadsSchema, request.body);
    return reply.send({ tribe: await tribes.setSquads(id, body.squadIds, actorOf(request)) });
  });

  /** The complete list of the tribe's managers (Tribe manager). */
  fastify.put("/tribes/:id/managers", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setTribeManagersSchema, request.body);
    return reply.send({ tribe: await tribes.setManagers(id, body.userIds, actorOf(request)) });
  });

  // -------------------------------------------------------------------------
  // Roles: names and descriptions, and one person's roles as a whole
  // -------------------------------------------------------------------------

  fastify.get("/roles", async (_request, reply) => {
    return reply.send({ roles: await roles.overview() });
  });

  fastify.put("/roles", async (request, reply) => {
    const body = parseOrThrow(updateRoleLabelsSchema, request.body);
    return reply.send({ roles: await roles.setLabels(body, actorOf(request)) });
  });

  fastify.get("/users/:id/roles", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send({ roles: await roles.forUser(id) });
  });

  /** Account role, squads (and which of them the person leads) and managed tribes, saved together. */
  fastify.put("/users/:id/roles", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setUserRolesSchema, request.body);
    return reply.send({ roles: await roles.setForUser(id, body, actorOf(request)) });
  });

  /** The complete list of projects assigned to the tribe directly. Each covers every environment. */
  fastify.put("/tribes/:id/projects", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setTribeProjectsSchema, request.body);
    return reply.send({ tribe: await tribes.setProjects(id, body.projectIds, actorOf(request)) });
  });

  // -------------------------------------------------------------------------
  // Projects: what applies in every environment
  // -------------------------------------------------------------------------

  /*
    Platform-wide addresses: a project, its status, attributes, squads, tribes, aliases,
    confirmation, merging and deletion are the same in every environment, so none of these
    names one. The older /projects/:id/environments/:environment/... forms below still work.
  */

  fastify.post("/projects", async (request, reply) => {
    const body = parseOrThrow(createProjectRequestSchema, request.body);
    const created = await adminProjects.create(body, actorOf(request), null);
    return reply.status(201).send({ project: await adminProjects.platformView(created.projectId) });
  });

  fastify.patch("/projects/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { name, squads, tribes, status, attributes } = parseOrThrow(updateProjectRequestSchema, request.body);
    if (status !== undefined || attributes !== undefined) {
      const instanceId = await adminProjects.anyInstanceId(id);
      await adminProjects.update(
        instanceId,
        { ...(status !== undefined ? { status } : {}), ...(attributes !== undefined ? { attributes } : {}) },
        actorOf(request),
      );
    }
    if (name !== undefined || squads !== undefined || tribes !== undefined) {
      await adminProjects.updateProject(
        id,
        { ...(name !== undefined ? { name } : {}), ...(squads !== undefined ? { squads } : {}), ...(tribes !== undefined ? { tribes } : {}) },
        actorOf(request),
      );
    }
    return reply.send({ project: await adminProjects.platformView(id) });
  });

  fastify.delete("/projects/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await adminProjects.remove(await adminProjects.anyInstanceId(id), actorOf(request)));
  });

  fastify.post("/projects/:id/confirm", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(confirmProjectRequestSchema, request.body ?? {});
    await adminProjects.confirm(await adminProjects.anyInstanceId(id), body, actorOf(request));
    return reply.send({ project: await adminProjects.platformView(id) });
  });

  fastify.post("/projects/:id/merge", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { targetProjectId, always } = parseOrThrow(mergeProjectRequestSchema, request.body);
    const { scansMoved, aliasCreated } = await adminProjects.merge(
      await adminProjects.anyInstanceId(id),
      { targetInstanceId: await adminProjects.anyInstanceId(targetProjectId), always },
      actorOf(request),
    );
    return reply.send({ targetProjectId, scansMoved, aliasCreated });
  });

  fastify.post("/projects/:id/aliases", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(aliasBodySchema, request.body);
    await adminProjects.addAlias(await adminProjects.anyInstanceId(id), body.aliasName, actorOf(request));
    return reply.status(201).send({ aliasName: body.aliasName });
  });

  fastify.delete("/projects/:id/aliases/:aliasName", async (request, reply) => {
    const params = parseOrThrow(
      z.object({ id: z.guid(), aliasName: z.string().min(1).max(255) }),
      request.params,
      "Params",
    );
    await adminProjects.removeAlias(await adminProjects.anyInstanceId(params.id), params.aliasName, actorOf(request));
    return reply.status(204).send();
  });

  // -------------------------------------------------------------------------
  // Projects
  // -------------------------------------------------------------------------

  /**
   * The last scan of each project in every environment, for Admin -> Projects. One entry per
   * environment, never a total: scans belong to their environment.
   */
  fastify.get("/projects/scans", async (request, reply) => {
    const { project: ids } = parseOrThrow(projectScansQuerySchema, request.query, "Query");
    const rows = await fastify.ctx.db.execute<
      Row<{ project_id: string; environment_id: string; environment_name: string; id: string; last_scan_at: Date | string | null; scan_count: number }>
    >(sql`
      SELECT a.project_id, a.environment_id, e.name AS environment_name, a.id, a.last_scan_at, a.scan_count
        FROM project_instance a JOIN environment e ON e.id = a.environment_id
       WHERE a.project_id = ANY(${sql.param(ids)}::uuid[])
       ORDER BY e.stage_order, lower(e.name)
    `);
    const projects: ProjectScansResponse["projects"] = {};
    for (const r of rowsOf(rows)) {
      (projects[r.project_id] ??= []).push({
        environmentId: r.environment_id,
        environmentName: r.environment_name,
        instanceId: r.id,
        lastScanAt: r.last_scan_at ? new Date(r.last_scan_at).toISOString() : null,
        scanCount: Number(r.scan_count),
      });
    }
    return reply.send({ projects } satisfies ProjectScansResponse);
  });

  projectRoute(fastify, { method: "POST", project: "/environments/:environment/projects" }, async (request, reply) => {
    const body = parseOrThrow(createProjectRequestSchema, request.body);
    const created = await adminProjects.create(body, actorOf(request), await requireScope(request));
    return reply.status(201).send({ project: created });
  });

  projectRoute(fastify, { method: "PATCH", project: "/projects/:id/environments/:environment" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateProjectInstanceRequestSchema, request.body);
    return reply.send({ project: await adminProjects.update(id, body, actorOf(request)) });
  });

  projectRoute(fastify, { method: "DELETE", project: "/projects/:id/environments/:environment" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const result = await adminProjects.remove(id, actorOf(request));
    return reply.send(result);
  });

  // -------------------------------------------------------------------------
  // Scan history
  // -------------------------------------------------------------------------

  /**
   * Remove one build from a project's history.
   *
   * Under `/admin` rather than beside the read-only `/scans` routes, and admin-only
   * while manual upload is open to any signed-in user. Upload is append-only -- a
   * wrong SBOM is corrected by uploading the right one -- whereas this destroys a
   * record that diffs and past reports point at, and nothing brings it back.
   *
   * Deleting the current build is allowed and promotes the one before it, which is
   * the case the endpoint mostly exists for: an SBOM uploaded against the wrong
   * project becomes its current state immediately, and the fix has to be able
   * to reach it. The response reports the promotion so the client knows the
   * project's whole current-state view just changed.
   */
  fastify.delete("/scans/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await adminScans.remove(id, actorOf(request)));
  });

  /**
   * Recover component locations from the stored SBOMs of scans ingested before the platform
   * recorded them.
   *
   * A batch at a time rather than one long request, and the response reports what is left so
   * the caller can decide whether to run it again. That keeps an estate with tens of thousands
   * of scans from turning this into a request that either times out or holds a connection open
   * for an hour.
   *
   * 409 rather than a queue when a run is already in progress: two concurrent passes would
   * read the same blobs and contend on the same rows for no gain, and an operator who clicked
   * twice should be told, not silently ignored.
   */
  fastify.post("/scans/backfill-sbom", async (request, reply) => {
    if (sbomBackfill.isRunning) {
      throw new ConflictError("An SBOM backfill is already running.", "backfill_in_progress");
    }

    const body = parseOrThrow(backfillSbomSchema, request.body ?? {});
    const result = await sbomBackfill.run(body.limit);

    await audit.record({
      actor: actorOf(request),
      // Kept as the existing action name rather than renamed with the job. The audit trail
      // is append-only and the admin page filters on an exact action string, so renaming it
      // would split one job's history into two namespaces at the point of the rename.
      action: "scan.backfill_locations",
      targetType: "scan",
      // A batch has no single target, so the key names the job rather than a row.
      targetId: "locations",
      // Spread so the interface's named fields satisfy the audit row's index signature; the
      // recorded values are the counts themselves, which is what makes a run explainable
      // afterwards ("processed 200, 3 unreadable") rather than merely logged as having
      // happened.
      metadata: { ...result },
    });

    return reply.send(result);
  });

  /** How much of the estate still has no provenance pass, for the admin screen. */
  fastify.get("/scans/backfill-sbom", async (_request, reply) => {
    return reply.send({
      pending: await sbomBackfill.pending(),
      running: sbomBackfill.isRunning,
    });
  });

  // -------------------------------------------------------------------------
  // Groups
  // -------------------------------------------------------------------------

  fastify.post("/groups", async (request, reply) => {
    const body = parseOrThrow(createGroupRequestSchema, request.body);
    // Groups are platform-wide: creating one names no environment.
    return reply.status(201).send({ group: await adminGroups.create(body, actorOf(request)) });
  });

  fastify.patch("/groups/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateGroupRequestSchema, request.body);
    return reply.send({ group: await adminGroups.update(id, body, actorOf(request)) });
  });

  /**
   * Replaces the whole membership rather than adding or removing one at a time.
   *
   * A PUT because it is idempotent and the body is the complete resulting set - sending the
   * same list twice leaves the group in the same state, which is what makes a retry after a
   * dropped response safe.
   */
  fastify.put("/groups/:id/members", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(setGroupMembersRequestSchema, request.body);
    return reply.send({ group: await adminGroups.setMembers(id, body, actorOf(request)) });
  });

  /** Deletes the group only. The projects in it are untouched. */
  fastify.delete("/groups/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    return reply.send(await adminGroups.remove(id, actorOf(request)));
  });

  // --- pending-confirmation resolution ---------------------------------------

  projectRoute(fastify, { method: "POST", project: "/projects/:id/environments/:environment/confirm" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(confirmProjectRequestSchema, request.body ?? {});
    return reply.send({ project: await adminProjects.confirm(id, body, actorOf(request)) });
  });

  fastify.post("/projects/:id/environments/:environment/merge", { preHandler: toInstance }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { targetProjectId, always } = parseOrThrow(mergeProjectRequestSchema, request.body);
    const targetInstanceId = await instanceOf(request, targetProjectId);
    const { scansMoved, aliasCreated } = await adminProjects.merge(id, { targetInstanceId, always }, actorOf(request));
    return reply.send({ targetProjectId, scansMoved, aliasCreated });
  });

  // --- aliases ---------------------------------------------------------------

  projectRoute(fastify, { method: "POST", project: "/projects/:id/environments/:environment/aliases" }, async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(aliasBodySchema, request.body);
    await adminProjects.addAlias(id, body.aliasName, actorOf(request));
    return reply.status(201).send({ aliasName: body.aliasName });
  });

  projectRoute(fastify, { method: "DELETE", project: "/projects/:id/environments/:environment/aliases/:aliasName" }, async (request, reply) => {
    const params = parseOrThrow(
      z.object({ id: z.guid(), aliasName: z.string().min(1).max(255) }),
      request.params,
      "Params",
    );
    await adminProjects.removeAlias(params.id, params.aliasName, actorOf(request));
    return reply.status(204).send();
  });

  // -------------------------------------------------------------------------
  // Attribute definitions
  // -------------------------------------------------------------------------

  fastify.post("/attribute-definitions", async (request, reply) => {
    const body = parseOrThrow(attributeDefinitionSchema, request.body);
    const created = await attributeDefinitions.create(body, actorOf(request));
    return reply.status(201).send({ definition: created });
  });

  fastify.patch("/attribute-definitions/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateAttributeDefinitionSchema, request.body);
    return reply.send({ definition: await attributeDefinitions.update(id, body, actorOf(request)) });
  });

  /**
   * `?purge=true` also strips the key from every project that carries it.
   * Without it, a definition still in use is refused with a 409 naming the
   * count, so nobody deletes 200 squad tags by reflex.
   */
  fastify.delete("/attribute-definitions/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const query = parseOrThrow(
      z.object({ purge: z.enum(["true", "false"]).default("false") }),
      request.query,
      "Query",
    );
    const result = await attributeDefinitions.remove(id, { purge: query.purge === "true" }, actorOf(request));
    return reply.send(result);
  });

  // -------------------------------------------------------------------------
  // CI ingest tokens
  // -------------------------------------------------------------------------

  fastify.get("/ingest-tokens", async (_request, reply) => {
    return reply.send({ tokens: await ingestTokens.list() });
  });

  fastify.post("/ingest-tokens", async (request, reply) => {
    const body = parseOrThrow(createIngestTokenRequestSchema, request.body);
    /*
      The token's environment is its own setting, chosen in the body (the schema requires one
      environment or "any"). Never taken from the request: creating a token is platform-wide.
    */
    const environmentId = body.unrestricted ? null : body.environmentId!;
    if (environmentId !== null) await fastify.ctx.environments.resolve(environmentId, UNRESTRICTED_READ);
    if ((await ingestTokens.list()).some((t) => t.name.toLowerCase() === body.name.toLowerCase())) {
      throw new ConflictError(`A token named "${body.name}" already exists.`);
    }
    const created = await ingestTokens.create({
      name: body.name,
      environmentId,
      description: body.description ?? null,
      createdByUserId: getUser(request).id,
    });

    await audit.record({
      actor: actorOf(request),
      action: "ingest_token.create",
      targetType: "ingest_token",
      targetId: created.id,
      metadata: { name: body.name },
    });

    const tokens = await ingestTokens.list();
    const summary = tokens.find((t) => t.id === created.id);
    if (!summary) throw new Error("created ingest token not found in listing");

    return reply.status(201).send({ token: summary, plaintext: created.token });
  });

  /**
   * Change which environment a token uploads to. A token from INGEST_TOKENS has no row and
   * cannot be changed here; it is always untied.
   */
  fastify.patch("/ingest-tokens/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(updateIngestTokenRequestSchema, request.body);
    // Checked against the environments that exist, so a token is never tied to nothing.
    if (body.environmentId) await fastify.ctx.environments.resolve(body.environmentId, UNRESTRICTED_READ);
    if (
      body.name !== undefined &&
      (await ingestTokens.list()).some((t) => t.id !== id && t.name.toLowerCase() === body.name!.toLowerCase())
    ) {
      throw new ConflictError(`A token named "${body.name}" already exists.`);
    }
    const before = await ingestTokens.update(id, body);
    if (!before) throw new NotFoundError("Ingest token");

    if (body.name !== undefined && body.name !== before.name) {
      await audit.record({
        actor: actorOf(request),
        action: "ingest_token.rename",
        targetType: "ingest_token",
        targetId: id,
        metadata: { name: body.name, from: before.name, to: body.name },
      });
    }

    if (body.environmentId !== undefined && body.environmentId !== before.environmentId) {
      await audit.record({
        actor: actorOf(request),
        action: "ingest_token.environment",
        targetType: "ingest_token",
        targetId: id,
        metadata: { name: before.name, from: before.environmentId, to: body.environmentId },
      });
    }
    if (body.description !== undefined && body.description !== before.description) {
      await audit.record({
        actor: actorOf(request),
        action: "ingest_token.description",
        targetType: "ingest_token",
        targetId: id,
        metadata: { name: before.name, from: before.description, to: body.description },
      });
    }

    const summary = (await ingestTokens.list()).find((t) => t.id === id);
    if (!summary) throw new NotFoundError("Ingest token");
    return reply.send({ token: summary });
  });

  fastify.delete("/ingest-tokens/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { permanent } = parseOrThrow(tokenDeleteQuerySchema, request.query, "Query");

    if (permanent) {
      const removed = await ingestTokens.remove(id);
      if (!removed) throw new NotFoundError("Ingest token");
      await audit.record({
        actor: actorOf(request),
        action: "ingest_token.delete",
        targetType: "ingest_token",
        targetId: id,
        // The name is the only trace left of the row, and it is what scans recorded.
        metadata: { name: removed.name, wasActive: removed.wasActive },
      });
      return reply.status(204).send();
    }

    const revoked = await ingestTokens.revoke(id);
    if (!revoked) throw new NotFoundError("Ingest token");

    await audit.record({
      actor: actorOf(request),
      action: "ingest_token.revoke",
      targetType: "ingest_token",
      targetId: id,
    });

    return reply.status(204).send();
  });

  // -------------------------------------------------------------------------
  // Vulnerability scanning
  // -------------------------------------------------------------------------

  // -------------------------------------------------------------------------
  // Platform settings
  // -------------------------------------------------------------------------

  /*
    Separate from /vuln/settings, which owns the scanning switches. This is for values that
    describe the estate rather than the scanner -- currently the staleness threshold, which
    is a property of how often an organization builds rather than of the software, and so
    belongs to whoever runs it rather than to whoever deployed it.
  */
  fastify.get("/settings", async (_request, reply) => {
    return reply.send({ settings: await settings.getPlatformSettings() });
  });

  fastify.patch("/settings", async (request, reply) => {
    const body = parseOrThrow(updatePlatformSettingsSchema, request.body);
    const actor = actorOf(request);
    const { before, after } = await settings.updatePlatformSettings(body, actor);

    // Recorded because it changes what every dashboard reports: a project that was
    // fine yesterday can be stale today with no scan having changed, and the audit trail is
    // what explains that to whoever asks.
    await audit.record({
      actor,
      action: "settings.update",
      targetType: "setting",
      targetId: "platform",
      metadata: { before, after },
    });

    return reply.send({ settings: after });
  });

  /*
    When Analytics flags a project as needing attention. Replaced whole rather than patched:
    the fields only make sense together (a multiplier is meaningless in fixed mode), so the
    form always sends the complete set and the audit entry shows both complete sets.
  */
  /*
    Which severities tables show as columns, for everyone. Read publicly through /vuln-status;
    only changed here.
  */
  fastify.put("/settings/severities", async (request, reply) => {
    const body = parseOrThrow(z.object({ severities: severityDisplaySchema }), request.body);
    const actor = actorOf(request);
    const { before, after } = await settings.updateSeverityDisplay(body.severities, actor);
    await audit.record({
      actor,
      action: "settings.update",
      targetType: "setting",
      targetId: "severities",
      metadata: { before, after },
    });
    return reply.send({ severities: after });
  });

  fastify.get("/settings/attention", async (_request, reply) => {
    return reply.send({ settings: await settings.getAttentionSettings() });
  });

  fastify.put("/settings/attention", async (request, reply) => {
    const body = parseOrThrow(attentionSettingsSchema, request.body);
    const actor = actorOf(request);
    const { before, after } = await settings.updateAttentionSettings(body, actor);
    // Recorded because it changes which teams Analytics names, with no build having changed.
    await audit.record({
      actor,
      action: "settings.update",
      targetType: "setting",
      targetId: "attention",
      metadata: { before, after },
    });
    return reply.send({ settings: after });
  });

  // -------------------------------------------------------------------------
  // Audit trail
  // -------------------------------------------------------------------------

  fastify.get("/audit-log", async (request, reply) => {
    const query = parseOrThrow(listAuditLogQuerySchema, request.query, "Query");
    return reply.send(await audit.list(query));
  });

  // -------------------------------------------------------------------------
  // Error log
  // -------------------------------------------------------------------------
  //
  // Deliberately separate from the audit trail rather than a filter on it. The audit trail
  // is evidence of what an administrator did and is never pruned; this is diagnostics of
  // what failed, and is. Merging them would mean either pruning the evidence or keeping
  // every rejected request forever.

  fastify.get("/errors", async (request, reply) => {
    const query = parseOrThrow(listApiErrorsQuerySchema, request.query, "Query");
    return reply.send(await apiErrors.list(query));
  });

  fastify.get("/errors/summary", async (_request, reply) => {
    return reply.send(await apiErrors.summary());
  });

  fastify.delete("/errors", async (request, reply) => {
    const user = getUser(request);
    const removed = await apiErrors.clear();
    await audit.record({
      actor: { id: user.id, email: user.email },
      action: "error_log.clear",
      targetType: "setting",
      targetId: "error.log",
      // The count is the whole outcome: clearing an empty log and discarding a thousand
      // failures are the same action and want telling apart.
      metadata: { removed },
    });
    return reply.send({ removed });
  });

  // -------------------------------------------------------------------------
  // Single sign-on
  // -------------------------------------------------------------------------

  /*
    One spelling of the redirect URI, built from the deployment's public URL.

    The provider compares this string exactly and reports a mismatch in the browser, where
    this platform never sees it -- so a second spelling somewhere would produce a failure that
    is invisible from here and takes a directory administrator to diagnose.
  */
  const oidcRedirectUri = (): string =>
    `${config.PUBLIC_URL.replace(/\/+$/, "")}${OIDC_CALLBACK_PATH}`;

  fastify.get("/auth/oidc", async (_request, reply) => {
    return reply.send(await settings.getOidcSettings());
  });

  fastify.put("/auth/oidc", async (request, reply) => {
    const body = parseOrThrow(oidcConnectionInputSchema, request.body);
    const before = await settings.getOidcSettings();
    await settings.setOidcConnection(body);
    const after = await settings.getOidcSettings();

    await audit.record({
      actor: actorOf(request),
      action: "auth.oidc_update",
      targetType: "setting",
      targetId: "auth.oidc",
      /*
        Whether a credential was replaced, never the credential -- not even a masked or
        truncated form of it. The issuer and client id are identifiers rather than secrets and
        are recorded in full, because "the connection changed" answers nothing six months
        later.
      */
      metadata: {
        issuerUrl: {
          from: before.connection?.issuerUrl ?? null,
          to: after.connection?.issuerUrl ?? null,
        },
        clientId: {
          from: before.connection?.clientId ?? null,
          to: after.connection?.clientId ?? null,
        },
        enabled: {
          from: before.connection?.enabled ?? false,
          to: after.connection?.enabled ?? false,
        },
        // Who gets an account made for them is an access decision, so both halves are kept.
        provisionOnSignIn: {
          from: before.connection?.provisionOnSignIn ?? null,
          to: after.connection?.provisionOnSignIn ?? null,
        },
        allowedEmailDomains: {
          from: before.connection?.allowedEmailDomains ?? [],
          to: after.connection?.allowedEmailDomains ?? [],
        },
        secretReplaced: body.clientSecret !== undefined && body.clientSecret !== "",
      },
    });

    return reply.send(after);
  });

  fastify.post("/auth/oidc/test", async (request, reply) => {
    const body = parseOrThrow(testOidcConnectionSchema, request.body ?? {});
    const redirectUri = oidcRedirectUri();

    /*
      A candidate may arrive without its secret: the provider shows that value once, so an
      administrator correcting a typo in the issuer has nothing to paste. Falling back to the
      stored secret is what lets the corrected URL be tested before it is saved.
    */
    const stored = await settings.oidcClientConfig();
    const candidate = body.connection;
    const clientConfig = candidate
      ? ((): typeof stored => {
          const secret = candidate.clientSecret ?? stored?.clientSecret ?? null;
          if (secret === null) return null;
          return {
            issuerUrl: candidate.issuerUrl,
            clientId: candidate.clientId,
            clientSecret: secret,
          };
        })()
      : stored;

    let diagnosis: OidcDiagnosis;
    if (clientConfig === null) {
      const noKey = !config.SECRETS_KEY;
      diagnosis = {
        ok: false,
        code: noKey ? "secrets_key_missing" : "not_configured",
        summary: noKey
          ? "This deployment has no SECRETS_KEY, so a client secret cannot be stored or read."
          : "No connection is configured yet.",
        hint: noKey
          ? "Add SECRETS_KEY to the environment and restart, then save the connection again."
          : "Enter the issuer URL, client id and client secret, then test.",
        detail: null,
        issuer: null,
        authorizationEndpoint: null,
        tokenEndpoint: null,
        jwksKeyCount: null,
        credentialsAccepted: null,
        redirectUri,
        checkedAt: new Date().toISOString(),
      };
    } else {
      diagnosis = await new OidcClient(clientConfig).diagnose(redirectUri);
    }

    /*
      Only a test of the stored connection is recorded. A verdict about an unsaved candidate
      would sit on the screen describing a configuration that was never kept.
    */
    if (!candidate) await settings.setOidcLastTest(diagnosis);

    await audit.record({
      actor: actorOf(request),
      action: "auth.oidc_test",
      targetType: "setting",
      targetId: "auth.oidc",
      metadata: { ok: diagnosis.ok, code: diagnosis.code, saved: !candidate },
    });

    return reply.send(diagnosis);
  });
  // -------------------------------------------------------------------------
  // Access requests
  // -------------------------------------------------------------------------

  /** Every sign-in attempt of the last 90 days, newest first: who, when, how and what came of it. */
  fastify.get("/sign-ins", async (request, reply) => {
    const query = parseOrThrow(signInQuerySchema, request.query, "Query");
    return reply.send(await signInLog.list(query));
  });

  /**
   * People the directory authenticated who have no account here.
   *
   * Reached through `requireAdmin` like everything else in this file, which matters more than
   * usual: the rows carry colleagues' names and addresses, and the queue would otherwise be a
   * staff directory readable by every account on the platform.
   */
  fastify.get("/access-requests", async (request, reply) => {
    const query = parseOrThrow(listAccessRequestsQuerySchema, request.query, "Query");
    const [requests, pendingCount, signOnEnabled] = await Promise.all([
      accessRequests.list(query),
      accessRequests.pendingCount(),
      settings.oidcEnabled(),
    ]);

    /*
      `signOnEnabled` travels with the list because an empty queue has two readings that must
      not look alike: nobody has been refused, or nothing is watching. Only single sign-on
      feeds this, so with sign-on switched off the queue can never fill and an empty list is
      not the reassurance it appears to be.
    */
    return reply.send({ requests, pendingCount, signOnEnabled });
  });

  /**
   * Mark a request dealt with, optionally naming the account that was created for it.
   *
   * Separate from creating the user. The two are one gesture on the screen, but an
   * administrator may equally have created the account last week by hand, and a resolution
   * that could only happen as a side effect of this screen's own create button would leave
   * those rows stuck on the queue forever.
   */
  fastify.post("/access-requests/:id/resolve", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const body = parseOrThrow(resolveAccessRequestSchema, request.body ?? {});

    const settled = await accessRequests.settle({
      id,
      status: "resolved",
      actor: actorOf(request),
      ...(body.userId ? { createdUserId: body.userId } : {}),
    });
    // Not a silent success. Two administrators working one queue is ordinary, and "I pressed
    // it and nothing happened" has to be distinguishable from "somebody got there first".
    if (!settled) throw new NotFoundError("No pending access request with that id");

    await audit.record({
      actor: actorOf(request),
      action: "access_request.resolve",
      targetType: "access_request",
      targetId: id,
      /*
        The request id and the account it produced, never the address. The address already
        lives in the access_request row, which is the record that legitimately holds it;
        copying it in here would make the audit log a second, never-pruned copy of personal
        data nobody asked for.
      */
      metadata: { from: "pending", to: "resolved", createdUserId: body.userId ?? null },
    });

    return reply.status(204).send();
  });

  /**
   * Set a request aside without creating anything.
   *
   * Kept distinct from deleting it. A later attempt by the same person opens a fresh request
   * rather than reviving this decision, so "I decided no, and they asked again" stays
   * visible -- which is the information an administrator actually wants on a second approach.
   */
  fastify.post("/access-requests/:id/dismiss", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");

    const settled = await accessRequests.settle({
      id,
      status: "dismissed",
      actor: actorOf(request),
    });
    if (!settled) throw new NotFoundError("No pending access request with that id");

    await audit.record({
      actor: actorOf(request),
      action: "access_request.dismiss",
      targetType: "access_request",
      targetId: id,
      metadata: { from: "pending", to: "dismissed" },
    });

    return reply.status(204).send();
  });
  // -------------------------------------------------------------------------
  // API tokens, platform-wide
  // -------------------------------------------------------------------------

  /**
   * Every personal API token that exists, with its owner.
   *
   * The oversight half of letting people mint their own. Self-service is deliberate -- a queue
   * behind an administrator is how four engineers end up sharing one token -- but it only
   * stays defensible if somebody can answer "how many write tokens exist and who holds them",
   * which is the question that matters after one goes missing.
   *
   * Never returns a secret, and there is nothing to return: only the hash is stored.
   */
  fastify.get("/api-tokens", async (_request, reply) => {
    return reply.send({ tokens: await apiTokens.listAll() });
  });

  /**
   * Revoke anybody's token.
   *
   * Takes effect on the next request rather than at some expiry: the lookup that authenticates
   * a token has the revocation in its predicate, so there is no window in which a revoked
   * token still works.
   */
  fastify.delete("/api-tokens/:id", async (request, reply) => {
    const { id } = parseOrThrow(idParamSchema, request.params, "Params");
    const { permanent } = parseOrThrow(tokenDeleteQuerySchema, request.query, "Query");

    if (permanent) {
      const deleted = await apiTokens.deleteAny(id);
      await audit.record({
        actor: actorOf(request),
        action: "api_token.delete",
        targetType: "api_token",
        targetId: id,
        metadata: {
          own: false,
          ownerEmail: deleted.userEmail,
          name: deleted.name,
          scope: deleted.scope,
        },
      });
      return reply.status(204).send();
    }

    const revoked = await apiTokens.revokeAny(id);

    await audit.record({
      actor: actorOf(request),
      action: "api_token.revoke",
      targetType: "api_token",
      targetId: id,
      /*
        Whose token, and what it could do -- never the token. `own: false` distinguishes an
        administrator revoking somebody else's credential from a person tidying up their own,
        which are different events that would otherwise share one action name.
      */
      metadata: {
        own: false,
        ownerEmail: revoked.userEmail,
        name: revoked.name,
        scope: revoked.scope,
      },
    });

    return reply.status(204).send();
  });
}
