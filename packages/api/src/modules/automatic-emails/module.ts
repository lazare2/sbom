import {
  emailPreviewSchema,
  emailReachSchema,
  emailTestSchema,
  saveAutomaticEmailSchema,
  saveEmailTemplateSchema,
  switchAutomaticEmailSchema,
} from "@sbom/shared";
import type { RouteMeta } from "../openapi/route-catalog.js";
import type { PlatformModule } from "../platform/module.js";
import { automaticEmailRoutes } from "./automatic-emails.routes.js";

const P = "/api/v1/admin/automatic-emails";
const doc = (summary: string, extra: Partial<RouteMeta> = {}): RouteMeta => ({ summary, tag: "Admin: automatic emails", auth: "admin", ...extra });

/** Automatic emails: monthly reports, daily summaries and alerts. Has no switch: each email has its own. */
export const automaticEmailsModule: PlatformModule = {
  id: "automatic-emails",
  name: "Automatic emails",
  description: "Monthly reports, daily summaries and alerts, sent to users, squads, tribes and other addresses.",
  routes: [{ prefix: "/admin/automatic-emails", access: "admin", plugin: automaticEmailRoutes }],
  routeDocs: {
    [`GET ${P}`]: doc("The automatic emails, with their last result."),
    [`POST ${P}`]: doc("Create an automatic email.", { body: saveAutomaticEmailSchema }),
    [`PUT ${P}/:id`]: doc("Change an automatic email. Messages not sent yet are cancelled.", { body: saveAutomaticEmailSchema }),
    [`PUT ${P}/:id/enabled`]: doc("Switch an automatic email on or off.", { body: switchAutomaticEmailSchema }),
    [`DELETE ${P}/:id`]: doc("Delete an automatic email. Its history stays."),
    [`POST ${P}/test`]: doc("Send a template once to your own notification email, marked as a test.", { body: emailTestSchema }),
    [`GET ${P}/choices`]: doc("The users, squads and tribes that can be picked as recipients."),
    [`POST ${P}/reach`]: doc("Who would receive an email now, and why others would not.", { body: emailReachSchema }),
    [`POST ${P}/preview`]: doc("Render a template with example data, or as one recipient would get it.", { body: emailPreviewSchema }),
    [`GET ${P}/history`]: doc("Messages of the last 180 days, by email, environment and result."),
    [`POST ${P}/history/:id/retry`]: doc("Send a failed message again."),
    [`GET ${P}/templates`]: doc("Templates, and the blocks and placeholders they can use."),
    [`PUT ${P}/templates/:id`]: doc("Change a template, for every automatic email that uses it.", { body: saveEmailTemplateSchema }),
    [`POST ${P}/templates/:id/duplicate`]: doc("Copy a template."),
    [`POST ${P}/templates/:id/restore`]: doc("Give a built-in template its default text back."),
    [`DELETE ${P}/templates/:id`]: doc("Delete a template nobody uses."),
  },
  jobs: [
    {
      name: "automatic emails",
      start: (ctx) => ctx.automaticEmailEngine.start(),
      stop: (ctx) => ctx.automaticEmailEngine.stop(),
    },
  ],
};
