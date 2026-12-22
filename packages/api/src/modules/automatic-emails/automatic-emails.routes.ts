import type { FastifyInstance, FastifyRequest } from "fastify";
import {
  emailHistoryQuerySchema,
  emailPreviewSchema,
  emailReachSchema,
  emailTestSchema,
  idParamSchema,
  saveAutomaticEmailSchema,
  saveEmailTemplateSchema,
  switchAutomaticEmailSchema,
} from "@sbom/shared";
import { parseOrThrow } from "../../lib/validate.js";
import { getUser } from "../../plugins/auth.plugin.js";
import { MailTransportError } from "../reports/mailer.js";

/** Automatic emails. Mounted with `admin` access: every address here needs an administrator. */
export async function automaticEmailRoutes(fastify: FastifyInstance): Promise<void> {
  const { automaticEmails } = fastify.ctx;
  const actor = (request: FastifyRequest) => {
    const user = getUser(request);
    return { id: user.id, email: user.email };
  };
  const id = (request: FastifyRequest) => parseOrThrow(idParamSchema, request.params, "Params").id;

  fastify.get("/", async (request) => automaticEmails.list(getUser(request).id));
  fastify.post("/", async (request, reply) =>
    reply.status(201).send(await automaticEmails.create(parseOrThrow(saveAutomaticEmailSchema, request.body, "Body"), actor(request))),
  );
  fastify.get("/choices", async () => automaticEmails.choices());
  fastify.post("/reach", async (request) => automaticEmails.reach(parseOrThrow(emailReachSchema, request.body, "Body")));
  fastify.post("/preview", async (request) => automaticEmails.preview(parseOrThrow(emailPreviewSchema, request.body, "Body")));

  fastify.get("/history", async (request) => automaticEmails.history(parseOrThrow(emailHistoryQuerySchema, request.query, "Query")));
  fastify.post("/history/:id/retry", async (request, reply) => {
    await automaticEmails.retry(id(request), actor(request));
    return reply.status(204).send();
  });

  fastify.get("/templates", async () => automaticEmails.templates());
  fastify.put("/templates/:id", async (request) =>
    automaticEmails.updateTemplate(id(request), parseOrThrow(saveEmailTemplateSchema, request.body, "Body"), actor(request)),
  );
  fastify.post("/templates/:id/duplicate", async (request, reply) =>
    reply.status(201).send(await automaticEmails.duplicateTemplate(id(request), actor(request))),
  );
  fastify.post("/templates/:id/restore", async (request) => automaticEmails.restoreTemplate(id(request), actor(request)));
  fastify.delete("/templates/:id", async (request, reply) => {
    await automaticEmails.deleteTemplate(id(request), actor(request));
    return reply.status(204).send();
  });

  fastify.put("/:id", async (request) =>
    automaticEmails.update(id(request), parseOrThrow(saveAutomaticEmailSchema, request.body, "Body"), actor(request)),
  );
  fastify.put("/:id/enabled", async (request) => {
    const body = parseOrThrow(switchAutomaticEmailSchema, request.body, "Body");
    return automaticEmails.setEnabled(id(request), body.enabled, body.includeExisting, actor(request));
  });
  fastify.delete("/:id", async (request, reply) => {
    await automaticEmails.remove(id(request), actor(request));
    return reply.status(204).send();
  });
  fastify.post("/test", async (request, reply) => {
    try {
      return await automaticEmails.sendTest(parseOrThrow(emailTestSchema, request.body, "Body"), actor(request));
    } catch (error) {
      // The platform worked and the mail server did not: say what it answered.
      if (!(error instanceof MailTransportError)) throw error;
      const { summary, hint } = error.diagnosis;
      return reply.status(502).send({ error: { code: "mail_not_sent", message: [summary, hint].filter(Boolean).join(" ") } });
    }
  });
}
