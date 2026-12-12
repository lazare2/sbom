import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { sql } from "drizzle-orm";
import { parseOrThrow } from "../../lib/validate.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { visibleProjects } from "../access/project-access.service.js";
import { readAccess } from "../environments/scope.js";
import { promotionDiffQuerySchema } from "@sbom/shared";
import { projectEnvironmentNames, toProjectRef, type ProjectRefRow } from "./project-sql.js";
import { ProjectInsightService } from "./project-insight.service.js";

const projectIdParamSchema = z.object({ id: z.string().uuid() });

const listProjectsQuerySchema = z.object({
  q: z.string().trim().max(200).optional(),
  limit: z.coerce.number().int().min(1).max(5000).default(1000),
});

/**
 * Projects: one per service name, spanning every environment it is deployed to.
 *
 * The list the access, squad, tribe and group pickers choose from. Filtered by the caller's
 * own reach, so a restricted reader only ever sees names they could already open.
 */
export async function projectRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.addHook("preHandler", fastify.requireAuth);

  fastify.get("/", async (request, reply) => {
    const query = parseOrThrow(listProjectsQuerySchema, request.query, "Query");
    const access = await readAccess(request);
    const search = query.q ? sql`AND p.name ILIKE ${"%" + escapeLike(query.q) + "%"}` : sql``;
    const rows = await fastify.ctx.db.execute<Row<ProjectRefRow>>(sql`
      SELECT p.id, p.name, ${projectEnvironmentNames("p")} AS environment_names
        FROM project p
       WHERE ${visibleProjects(access.projects, "p")} ${search}
       ORDER BY lower(p.name)
       LIMIT ${query.limit}
    `);
    return reply.send({ projects: rowsOf(rows).map(toProjectRef) });
  });

  const { db, environments, diff, settings } = fastify.ctx;
  const insight = new ProjectInsightService({ db, environments, diff });

  /** One project across its environments: each build, and every finding listed once. */
  fastify.get("/:id", async (request, reply) => {
    const { id } = parseOrThrow(projectIdParamSchema, request.params, "Params");
    return reply.send(
      await insight.detail(id, await readAccess(request), await settings.staleInterval(), await settings.vulnScanningEnabled()),
    );
  });

  /** What deploying one environment's build to another would change: packages and findings. */
  fastify.get("/:id/deploy-diff", async (request, reply) => {
    const { id } = parseOrThrow(projectIdParamSchema, request.params, "Params");
    const query = parseOrThrow(promotionDiffQuerySchema, request.query, "Query");
    return reply.send(
      await insight.promotion(
        id,
        query.from,
        query.to,
        await readAccess(request),
        await settings.staleInterval(),
        await settings.vulnScanningEnabled(),
      ),
    );
  });
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}
