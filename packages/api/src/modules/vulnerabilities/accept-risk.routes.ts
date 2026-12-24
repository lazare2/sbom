import { sql } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { acceptRiskSchema, acceptRisksSchema, idParamSchema } from "@sbom/shared";
import { ForbiddenError, NotFoundError } from "../../lib/errors.js";
import { rowsOf, type Row } from "../../lib/rows.js";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import { instanceReadableBy } from "../environments/environment.service.js";
import { readAccess } from "../environments/scope.js";
import { leadRoleOf } from "../squads/leads.js";

/**
 * "Accept risk" for team leads: one project of a squad they lead, a reason, an end date.
 *
 * Decided alone - there is no request step and developers cannot ask (a product decision). An
 * administrator may use this too; their wider, estate-wide option stays on the admin routes.
 *
 * The result is an ordinary accepted risk (`vulnerability_suppression`), so every count, list,
 * export and VEX document already honours it, and it stops applying when its end date passes.
 */
export async function acceptRiskRoutes(fastify: FastifyInstance): Promise<void> {
  fastify.addHook("preHandler", fastify.requireAuth);
  const { vulnerabilities, projects, audit, vulnWorker, db } = fastify.ctx;

  /** Who is accepting, and as what. Refuses anybody who may not. */
  const accepting = async (request: FastifyRequest, id: string) => {
    const user = getUser(request);

    // Named with the roles' names as the administrator set them, here and in the audit record.
    const labels = await fastify.ctx.roles.labels();
    const roleName = (key: "admin" | "squad_lead" | "tribe_manager") => labels.find((l) => l.key === key)!.name;
    const leadRole = user.role === "admin" ? null : await leadRoleOf(db, user.id, id);
    if (user.role !== "admin" && leadRole === null) {
      throw new ForbiddenError(
        `Only a ${roleName("squad_lead").toLowerCase()} of this project's squad, a ${roleName("tribe_manager").toLowerCase()} of its tribe, or an ${roleName("admin").toLowerCase()} can accept a risk here.`,
      );
    }

    const actor = {
      id: user.id,
      email: user.email,
      ...(request.apiToken ? { viaToken: request.apiToken.name } : {}),
    };
    return { actor, acceptedAs: roleName(user.role === "admin" ? "admin" : leadRole!) };
  };

  /** Any instance of the project the caller may read. Outside their access is a 404, as reading the project would be. */
  const readableInstance = async (request: FastifyRequest, projectId: string): Promise<string> => {
    const readable = await db.execute<Row<{ id: string }>>(sql`
      SELECT a.id FROM project_instance a
       WHERE a.project_id = ${projectId}::uuid AND ${instanceReadableBy("a", await readAccess(request))}
       LIMIT 1
    `);
    const id = rowsOf(readable)[0]?.id;
    if (!id) throw new NotFoundError("Project");
    return id;
  };

  /** `id` is any instance of the project the caller may read; the risk covers the project. */
  const accept = async (request: FastifyRequest, reply: FastifyReply, id: string, projectId: string) => {
    const body = parseOrThrow(acceptRiskSchema, request.body);
    const { actor, acceptedAs } = await accepting(request, id);
    const created = await vulnerabilities.createSuppression(
      {
        vulnerabilityId: body.vulnerabilityId,
        ...(body.componentId !== undefined ? { componentId: body.componentId } : {}),
        projectId,
        reason: body.reason,
        expiresAt: body.expiresAt,
        vexStatus: body.vexStatus,
        ...(body.vexJustification ? { vexJustification: body.vexJustification } : {}),
      },
      actor,
    );

    await audit.record({
      actor,
      action: "vuln.suppression_create",
      targetType: "vulnerability",
      targetId: body.vulnerabilityId,
      metadata: {
        reason: body.reason,
        componentId: body.componentId ?? null,
        projectId,
        expiresAt: body.expiresAt,
        vexStatus: body.vexStatus,
        vexJustification: body.vexJustification ?? null,
        acceptedAs,
      },
    });

    // Snapshots exclude accepted risks, so the dashboards are rebuilt as on the admin route.
    vulnWorker.requestSummaryRefresh();
    return reply.status(201).send(created);
  };

  fastify.post("/projects/:id/accepted-risks", async (request, reply) => {
    const { id: projectId } = parseOrThrow(idParamSchema, request.params, "Params");
    return accept(request, reply, await readableInstance(request, projectId), projectId);
  });

  /** A whole row of the table by package: one reason, end date and assessment, one accepted risk for each finding. */
  fastify.post("/projects/:id/accepted-risks/batch", async (request, reply) => {
    const { id: projectId } = parseOrThrow(idParamSchema, request.params, "Params");
    const id = await readableInstance(request, projectId);
    const body = parseOrThrow(acceptRisksSchema, request.body);
    const { actor, acceptedAs } = await accepting(request, id);
    const advisories = [...new Set(body.findings.map((f) => f.vulnerabilityId))];
    const { ids } = await vulnerabilities.acceptRisks(projectId, body, actor, async (tx) => {
      // One record per advisory, so looking up a CVE in the audit log finds it as before.
      for (const vulnerabilityId of advisories) {
        await audit.record(
          {
            actor,
            action: "vuln.suppression_create",
            targetType: "vulnerability",
            targetId: vulnerabilityId,
            metadata: {
              reason: body.reason,
              componentIds: body.findings.filter((f) => f.vulnerabilityId === vulnerabilityId).map((f) => f.componentId),
              projectId,
              expiresAt: body.expiresAt,
              vexStatus: body.vexStatus,
              vexJustification: body.vexJustification ?? null,
              acceptedAs,
              acceptedTogether: body.findings.length,
            },
          },
          tx,
        );
      }
    });
    vulnWorker.requestSummaryRefresh();
    return reply.status(201).send({ accepted: ids.length });
  });
}
