import { repositoryServerInputSchema, repositoryServerTestSchema, repositoryServerUpdateSchema } from "@sbom/shared";
import type { AppContext } from "../../context.js";
import type { PlatformModule } from "../platform/module.js";
import { repositoryAdminRoutes } from "./repositories.routes.js";
import { RepositoryServersService } from "./repositories.service.js";

let built: RepositoryServersService | null = null;

/**
 * Repositories: code hosts (GitLab first) the platform reads repositories from, read only, with
 * a token an administrator sets up. Always on: nothing reaches a server until one is added.
 */
export const repositoriesModule: PlatformModule = {
  id: "repositories",
  name: "Repositories",
  description: "Connects GitLab servers with a read-only token, to find repositories by name.",

  services: (ctx: AppContext) => {
    built = new RepositoryServersService({ db: ctx.db, config: ctx.config, audit: ctx.audit });
    return built;
  },

  routes: [
    {
      prefix: "/admin/repositories",
      access: "admin",
      plugin: repositoryAdminRoutes(() => {
        if (!built) throw new Error("repositories services are not built yet");
        return built;
      }),
    },
  ],

  routeDocs: {
    "GET /api/v1/admin/repositories/servers": {
      summary: "The connected repository servers (GitLab). Never a token, only whether one is stored.",
      tag: "Repositories",
      auth: "admin",
      notes: "Each with the result of its last connection test, which any change to the address, token or CA certificate clears.",
    },
    "POST /api/v1/admin/repositories/servers": {
      summary: "Adds a GitLab server: a name, its address and a token (read_api is enough).",
      tag: "Repositories",
      auth: "admin",
      body: repositoryServerInputSchema,
      notes: "The token is sealed with SECRETS_KEY and never returned. 409 when the name is taken. Audited as repository_server.create.",
    },
    "PATCH /api/v1/admin/repositories/servers/:id": {
      summary: "Changes a server's name, address, token or CA certificate. An omitted token keeps the stored one.",
      tag: "Repositories",
      auth: "admin",
      body: repositoryServerUpdateSchema,
      notes: "Audited as repository_server.update, without the token.",
    },
    "DELETE /api/v1/admin/repositories/servers/:id": {
      summary: "Removes a server and its stored token.",
      tag: "Repositories",
      auth: "admin",
      notes: "Audited as repository_server.delete.",
    },
    "POST /api/v1/admin/repositories/servers/test": {
      summary: "Tests a server: reaches it, checks the token and reads one repository.",
      tag: "Repositories",
      auth: "admin",
      body: repositoryServerTestSchema,
      notes:
        "Always 200: the result's code says which step failed (unreachable, timeout, tls_untrusted, not_gitlab, " +
        "token_rejected, token_expired, token_no_read ...) with a hint. With { id }, tests the saved server and keeps " +
        "the result. With { connection }, tests the form as typed without saving (an omitted token means the saved one " +
        "when id is given too). Each request gives up after 10 seconds.",
    },
    "GET /api/v1/admin/repositories/search": {
      summary: "One page (20) of a server's repositories whose names contain q, as GitLab ranks them.",
      tag: "Repositories",
      auth: "admin",
      notes:
        "q needs at least 3 characters. An address or a path (with a slash) is looked up directly. A page is kept two " +
        "minutes; at most 4 requests go to one server at a time; 60 searches a minute. 502 when GitLab cannot answer, " +
        "429 when it asked to slow down. total is null when GitLab does not count (past 10,000).",
    },
  },
};
