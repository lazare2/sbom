import type { FastifyInstance, FastifyReply, FastifyRequest, HTTPMethods, RouteShorthandOptions } from "fastify";
import { sql } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "../../db/client.js";
import { NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { parseOrThrow } from "../../lib/validate.js";
import { instanceReadableBy } from "../environments/environment.service.js";
import { readAccess } from "../environments/scope.js";

/**
 * How a project in one environment is addressed: `/projects/:id/environments/:environment/...`.
 *
 * The database keeps one instance row per project and environment, and the services work by that
 * row's id. Callers never need it, so the step before a handler finds the row from the project
 * and environment in the address, and the step after it answers with the project's own id.
 */

const projectInEnvironmentParams = z.object({ id: z.guid(), environment: z.string().trim().min(1).max(128) });
const environmentParams = z.object({ environment: z.string().trim().min(1).max(128) });

type Handler = (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;

interface ProjectRoute {
  method: HTTPMethods;
  /** With `:id` and `:environment`, or `:environment` alone. */
  project: string;
  options?: RouteShorthandOptions;
}

/** Registers a handler that works on one instance at the address of its project. */
export function projectRoute(fastify: FastifyInstance, route: ProjectRoute, handler: Handler): void {
  fastify.route({
    ...route.options,
    method: route.method,
    url: route.project,
    preHandler: route.project.includes("/:id/environments/") ? toInstance : toEnvironment,
    preSerialization: async (_request: FastifyRequest, _reply: FastifyReply, payload: unknown) => inProjectTerms(payload),
    handler,
  });
}

/** `/environments/:environment/...`: the environment in the address wins over `?environment=`. */
async function toEnvironment(request: FastifyRequest): Promise<void> {
  const { environment } = parseOrThrow(environmentParams, request.params, "Params");
  request.resolvedScope = await request.server.ctx.environments.resolve(environment, await readAccess(request));
}

/** `/projects/:id/environments/:environment/...`: hands the handler that instance's own id. */
export async function toInstance(request: FastifyRequest): Promise<void> {
  const { id, environment } = parseOrThrow(projectInEnvironmentParams, request.params, "Params");
  const access = await readAccess(request);
  const scope = await request.server.ctx.environments.resolve(environment, access);
  request.resolvedScope = scope;
  const instanceId = await instanceOf(request, id);
  request.params = { ...(request.params as object), id: instanceId };
}

/**
 * The project's instance in the environment this request is about.
 *
 * Not there and not allowed answer the same, so the response does not reveal a project the
 * caller was not granted.
 */
export async function instanceOf(request: FastifyRequest, projectId: string): Promise<string> {
  const scope = request.resolvedScope;
  if (!scope) throw new Error("instanceOf needs the environment resolved first");
  const rows = await request.server.ctx.db.execute<Row<{ id: string }>>(sql`
    SELECT a.id FROM project_instance a
     WHERE a.project_id = ${projectId}::uuid
       AND a.environment_id = ${scope.id}::uuid
       AND ${instanceReadableBy("a", await readAccess(request))}
  `);
  const found = rowsOf(rows)[0];
  if (!found) throw new NotFoundError("Project in this environment");
  return found.id;
}

// --- what the answers say ------------------------------------------------------------------

type Json = Record<string, unknown>;

function isPlainObject(value: unknown): value is Json {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Calls `visit` on every object in a response. An audit entry's metadata is a record, not ours to edit. */
function eachObject(value: unknown, visit: (object: Json) => void): void {
  if (Array.isArray(value)) {
    for (const item of value) eachObject(item, visit);
  } else if (isPlainObject(value)) {
    visit(value);
    for (const [key, child] of Object.entries(value)) {
      if (key !== "metadata" && child !== null && typeof child === "object") eachObject(child, visit);
    }
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Adds `projectId` and `environmentId` beside every `instanceId` in a response.
 *
 * Done once, as an answer leaves, rather than in each of the two dozen queries that return a
 * project: none can be forgotten, and nothing already in the answer changes. One indexed
 * lookup, and none at all when the answer names no project. A project that has been
 * deleted since (old reports name them) gets neither field.
 */
export async function addProjectIds(db: Database, payload: unknown): Promise<void> {
  const ids = new Set<string>();
  eachObject(payload, (o) => {
    // One that names its project already knows better: an accepted risk covers every environment.
    if (typeof o.instanceId === "string" && !("projectId" in o) && UUID.test(o.instanceId)) ids.add(o.instanceId.toLowerCase());
  });
  if (ids.size === 0) return;

  const rows = await db.execute<Row<{ id: string; project_id: string; environment_id: string }>>(sql`
    SELECT id, project_id, environment_id FROM project_instance
     WHERE id IN (SELECT jsonb_array_elements_text(${JSON.stringify([...ids])}::jsonb)::uuid)
  `);
  const byId = new Map(rowsOf(rows).map((r) => [r.id, r]));
  eachObject(payload, (o) => {
    if (typeof o.instanceId !== "string" || "projectId" in o) return;
    const row = byId.get(o.instanceId.toLowerCase());
    if (!row) return;
    o.projectId = row.project_id;
    o.environmentId = row.environment_id;
  });
}

/**
 * The answer of a project address: the instance's own id is left out, and a project's `id` is
 * the project's.
 *
 * Returns a copy. A handler may hand out an object it also keeps.
 */
export function inProjectTerms(payload: unknown): unknown {
  if (Array.isArray(payload)) return payload.map(inProjectTerms);
  if (!isPlainObject(payload)) return payload;

  // A project as a row or a page of its own (ProjectInstanceSummary): its id is the project's.
  const isProject = typeof payload.projectId === "string" && "latestScanId" in payload && isPlainObject(payload.environment);

  const out: Json = {};
  for (const [key, value] of Object.entries(payload)) {
    if (key === "instanceId") continue;
    if (isProject && key === "projectId") continue;
    if (isProject && key === "id") out.id = payload.projectId;
    else out[key] = inProjectTerms(value);
  }
  return out;
}
