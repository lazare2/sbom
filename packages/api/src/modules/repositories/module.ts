import { linkRepositorySchema, repositoryCheckSettingsSchema, repositoryServerInputSchema, repositoryServerTestSchema, repositoryServerUpdateSchema } from "@sbom/shared";
import type { AppContext } from "../../context.js";
import type { PlatformModule } from "../platform/module.js";
import { repositoryAdminRoutes } from "./repositories.routes.js";
import { RepositoryCheckService } from "./check.service.js";
import { RepositoryLinksService } from "./links.service.js";
import { RepositoryServersService } from "./repositories.service.js";
import { buildLook, look } from "./look/index.js";
import { lookAdminRoutes, lookProjectRoutes, lookRouteDocs } from "./look/look.routes.js";
import { packagesAdminRoutes, packagesRouteDocs } from "./packages/packages.routes.js";
import { buildSource, source } from "../source/index.js";
import { sourceAdminRoutes, sourceProjectRoutes, sourceRouteDocs } from "../source/source.routes.js";

let built: RepositoryServersService | null = null;
let linksBuilt: RepositoryLinksService | null = null;
let checkBuilt: RepositoryCheckService | null = null;

/**
 * Repositories: code hosts (GitLab first) the platform reads repositories from, read only, with
 * a token an administrator sets up. Always on: nothing reaches a server until one is added.
 */
export const repositoriesModule: PlatformModule = {
  id: "repositories",
  name: "Repositories",
  description: "Connects GitLab servers with a read-only token, to find repositories by name and read the packages in their lock files.",

  services: (ctx: AppContext) => {
    built = new RepositoryServersService({ db: ctx.db, config: ctx.config, audit: ctx.audit });
    linksBuilt = new RepositoryLinksService({ db: ctx.db, audit: ctx.audit, servers: built });
    checkBuilt = new RepositoryCheckService({ db: ctx.db, audit: ctx.audit, servers: built, links: linksBuilt, logger: ctx.logger });
    buildSource(ctx, built, linksBuilt);
    buildLook(ctx, built, linksBuilt, checkBuilt);
    return built;
  },

  routes: [
    {
      prefix: "/admin/repositories",
      access: "admin",
      plugin: repositoryAdminRoutes(
        () => {
          if (!built) throw new Error("repositories services are not built yet");
          return built;
        },
        () => {
          if (!linksBuilt) throw new Error("repositories services are not built yet");
          return linksBuilt;
        },
        () => {
          if (!checkBuilt) throw new Error("repositories services are not built yet");
          return checkBuilt;
        },
      ),
    },
    { prefix: "/admin/repositories/source", access: "admin", plugin: sourceAdminRoutes },
    { prefix: "", access: "user", plugin: sourceProjectRoutes },
    { prefix: "/admin/repositories/look", access: "admin", plugin: lookAdminRoutes },
    { prefix: "/admin/repositories/packages", access: "admin", plugin: packagesAdminRoutes },
    { prefix: "", access: "user", plugin: lookProjectRoutes },
  ],

  jobs: [
    {
      name: "source packages",
      // Reads what is waiting, also what a restart interrupted; idle while switched off.
      start: () => source().service.start(),
      stop: () => source().service.stop(),
    },
    {
      name: "build packages",
      // Off after an upgrade. One lock file at a time, behind new builds.
      start: () => source().build.service.start(),
      stop: () => source().build.service.stop(),
    },
    {
      name: "look at repositories",
      // Off after an upgrade: then it asks GitLab nothing. One request at a time per server.
      start: () => look().rounds.start(),
      stop: () => look().rounds.stop(),
    },
    {
      name: "repository check",
      // Checks once a minute whether the scheduled check is due; idle until a server is added.
      start: () => checkBuilt?.start(),
      stop: () => checkBuilt?.stop(),
    },
  ],

  routeDocs: {
    ...sourceRouteDocs,
    ...lookRouteDocs,
    ...packagesRouteDocs,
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
    "GET /api/v1/admin/repositories/projects": {
      summary: "Projects whose names contain q, platform-wide, to choose one to link (20 at most).",
      tag: "Repositories",
      auth: "admin",
    },
    "GET /api/v1/admin/repositories/links/:projectId": {
      summary: "A project's repositories in full: server, GitLab id, path, state, who linked it and when.",
      tag: "Repositories",
      auth: "admin",
      notes: "Everyone who can read a project sees its repositories (server, path, address, state) in the project's own answer.",
    },
    "POST /api/v1/admin/repositories/links": {
      summary: "Links a project to a repository: { projectId, serverId, repoId }. Platform-wide, not per environment.",
      tag: "Repositories",
      auth: "admin",
      body: linkRepositorySchema,
      notes: "The repository is read from GitLab first. 409 when already linked. Audited as project_repository.link.",
    },
    "DELETE /api/v1/admin/repositories/links/:id": {
      summary: "Removes a link. Audited as project_repository.unlink.",
      tag: "Repositories",
      auth: "admin",
    },
    "GET /api/v1/admin/repositories/suggestions": {
      summary: "Links the platform proposes, strongest first, and the state of the look for them. ?project= for one project.",
      tag: "Repositories",
      auth: "admin",
      notes:
        "reason: ci (the pipeline sent repository_id or repository_url), name_and_commit (the name matches, and the " +
        "repository holds the project's last built commit), name (the name matches; no commit known). match: exact, " +
        "contains or similar. Up to three per project, scored locally against every repository the servers list " +
        "(listed in full at most once a day). Nothing is linked until accepted.",
    },
    "GET /api/v1/admin/repositories/two-repositories": {
      summary: "Projects whose builds named more than one repository (repository_id or repository_url) in the last 90 days.",
      tag: "Repositories",
      auth: "admin",
      notes: "Usually two pipelines uploading under one project name. Empty while pipelines send neither field.",
    },
    "POST /api/v1/admin/repositories/suggestions/scan": {
      summary: "Starts looking for suggestions in the background, one GitLab request at a time.",
      tag: "Repositories",
      auth: "admin",
      notes: "202 with the state; does nothing while a look is running. Stops at once when GitLab asks to slow down.",
    },
    "POST /api/v1/admin/repositories/suggestions/:id/accept": {
      summary: "Accepts a suggestion: the link is made as with POST /links.",
      tag: "Repositories",
      auth: "admin",
    },
    "POST /api/v1/admin/repositories/suggestions/:id/dismiss": {
      summary: "Dismisses a suggestion. It is kept, so the same repository is not proposed for the project again.",
      tag: "Repositories",
      auth: "admin",
    },
    "GET /api/v1/admin/repositories/check": {
      summary: "The scheduled check of linked repositories: its settings, last run, next run, and the links with a problem.",
      tag: "Repositories",
      auth: "admin",
      notes:
        "problems lists links whose repository GitLab reports archived or marked for deletion, or no longer finds. " +
        "A moved or renamed repository is followed by its id: its path is updated and audited as project_repository.moved.",
    },
    "PUT /api/v1/admin/repositories/check/settings": {
      summary: "Switches the scheduled check, sets how often (6, 12, 24, 48 or 168 hours) and whether it also looks for suggestions.",
      tag: "Repositories",
      auth: "admin",
      body: repositoryCheckSettingsSchema,
      notes: "Audited as repository_check.settings.",
    },
    "POST /api/v1/admin/repositories/check/run": {
      summary: "Starts a check now, in the background. 202; nothing happens while one runs.",
      tag: "Repositories",
      auth: "admin",
      notes:
        "One GitLab request per repository, one at a time. When GitLab no longer finds half or more of a server's " +
        "repositories (3 or more), none is marked gone: the token has more likely lost access.",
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
